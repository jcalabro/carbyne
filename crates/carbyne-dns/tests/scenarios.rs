//! Resolver behavior against scripted nameservers in `SimEngine`.
//!
//! Each scenario runs once per property case, so the simulator's latencies differ every time.

#![allow(
    clippy::future_not_send,
    clippy::large_futures,
    clippy::large_stack_arrays,
    clippy::large_types_passed_by_value
)]

use core::cell::{Cell, RefCell};
use core::fmt::Write;
use core::future::{Future, poll_fn};
use core::mem::MaybeUninit;
use core::pin::pin;
use core::task::Poll;

use carbyne_bytes::{ByteBuf, InlineStr};
use carbyne_collections::InlineVec;
use carbyne_dns::{
    ArenaDnsExt, DnsError, DnsIo, DnsResolver, DnsSocketFactory, DnsStats, MAX_CACHED_IPS,
    MAX_CNAME_DEPTH, ResolverConfig,
};
use carbyne_io::{ShardId, TcpConn, UdpSock};
use carbyne_net::{
    DnsClass, DnsHeader, DnsMessage, DnsName, DnsOpcode, DnsQuestion, DnsRcode, DnsRdata,
    DnsRecord, DnsRecordType, IpAddr, IpVersion, Ipv4Addr, Ipv6Addr, ResolvConfig, SocketAddr,
    decode_dns_tcp_frame, encode_dns_message, encode_dns_tcp_frame,
};
use carbyne_ops::semconv::{DNS_CACHE_LOOKUPS, DNS_DROPPED_REPLIES};
use carbyne_ops::{Registry, RegistryConfig, Telemetry, TextFormat};
use carbyne_prop::{PropRng, PropRunner};
use carbyne_rand::{SecureRng, Seed};
use carbyne_runtime::{ArenaRuntimeExt, Either, race};
use carbyne_sim::{SimConfig, SimEngine, SimNet, SimSocketFactory, SwarmProfile, map_sim_memory};
use carbyne_sys::{ErrorKind, OsError};
use carbyne_time::{Duration, Instant};

type Outcome = Result<(), &'static str>;
type Ips = InlineVec<IpAddr, MAX_CACHED_IPS>;

const SERVERS: u16 = 2;
const CLIENT: u16 = 2;
/// Longest reply that scripted nameservers can send.
const MAX_TCP_REPLY: usize = 8_192;
const APP_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 77);
const APP_IP6: Ipv6Addr = Ipv6Addr::new(0xFD00, 0, 0, 0, 0, 0, 0, 0x77);

/// One query as a scripted nameserver sees it.
struct Query<'q> {
    server: u16,
    tcp: bool,
    msg: DnsMessage<'q>,
    question: DnsQuestion,
    /// How many times to send the UDP reply.
    copies: Cell<u32>,
    /// How long to pause after the first part of a TCP reply.
    pause_ms: Cell<u64>,
}

impl Query<'_> {
    fn is(&self, name: &str) -> bool {
        self.question.name.as_str() == name
    }

    fn edns_size(&self) -> Option<u16> {
        match self.msg.opt()?.rdata {
            DnsRdata::Opt {
                udp_payload_size, ..
            } => Some(udp_payload_size),
            _ => None,
        }
    }
}

/// Everything a scenario's client code needs.
struct Client<'r, 'a> {
    resolver: &'r DnsResolver<'a>,
    io: &'r DnsIo<'a, 'r, SimSocketFactory<'a>>,
    rng: RefCell<SecureRng>,
    telemetry: &'r Telemetry<'a>,
}

impl Client<'_, '_> {
    async fn a(&self, host: &str) -> Result<Ips, DnsError> {
        let mut rng = self.rng.borrow_mut().fork();
        let mut out = Ips::new();
        self.resolver
            .resolve_a(self.io, &mut rng, host, &mut out)
            .await
            .map(|_| out)
    }

    async fn aaaa(&self, host: &str) -> Result<Ips, DnsError> {
        let mut rng = self.rng.borrow_mut().fork();
        let mut out = Ips::new();
        self.resolver
            .resolve_aaaa(self.io, &mut rng, host, &mut out)
            .await
            .map(|_| out)
    }

    async fn sleep_ms(&self, ms: u64) {
        let _ = self
            .io
            .ctx
            .sleep(Duration::from_millis_saturating(ms))
            .await;
    }

    async fn both(&self, host: &str) -> Result<Ips, DnsError> {
        let mut rng = self.rng.borrow_mut().fork();
        let mut out = Ips::new();
        self.resolver
            .resolve_ips(self.io, &mut rng, host, &mut out)
            .await
            .map(|_| out)
    }

    fn stats(&self) -> DnsStats {
        self.resolver.stats()
    }

    /// Adds up the Prometheus samples of `metric` whose labels start with `labels`.
    fn sample(&self, metric: &str, labels: &str) -> f64 {
        let mut raw = [MaybeUninit::<u8>::uninit(); 64 * 1024];
        let mut page = ByteBuf::from_uninit_slice(&mut raw);
        let done = self
            .telemetry
            .scrape(TextFormat::Prometheus)
            .fill(&mut page);
        assert_eq!(done, Ok(true));
        core::str::from_utf8(page.as_bytes())
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_prefix(metric)?.strip_prefix('{'))
            .filter(|line| line.starts_with(labels))
            .map(|line| line.rsplit(' ').next().unwrap().parse::<f64>().unwrap())
            .sum()
    }
}

/// The application's address of the type `q` asks for.
fn app_record(q: &Query<'_>, ttl: u32) -> DnsRecord<'static> {
    let rdata = if q.question.qtype == DnsRecordType::Aaaa {
        DnsRdata::Aaaa(APP_IP6)
    } else {
        DnsRdata::A(APP_IP)
    };

    record(q.question.name.as_str(), ttl, rdata)
}

fn reply_app(q: &Query<'_>, ttl: u32, out: &mut ByteBuf<'_>) {
    reply(q, DnsRcode::NoError, &[app_record(q, ttl)], &[], out);
}

/// Whether `res` is the application's IPv4 address, then its IPv6 one.
fn both_families(res: &Result<Ips, DnsError>) -> bool {
    res.as_ref()
        .is_ok_and(|ips| ips.as_slice() == [IpAddr::V4(APP_IP), IpAddr::V6(APP_IP6)])
}

const fn ensure(cond: bool, msg: &'static str) -> Outcome {
    if cond { Ok(()) } else { Err(msg) }
}

fn only(res: &Result<Ips, DnsError>, ip: Ipv4Addr) -> bool {
    res.as_ref()
        .is_ok_and(|ips| ips.as_slice() == [IpAddr::V4(ip)])
}

fn name(text: &str) -> DnsName {
    DnsName::parse(text).unwrap()
}

fn record(owner: &str, ttl: u32, rdata: DnsRdata<'static>) -> DnsRecord<'static> {
    let rtype = match rdata {
        DnsRdata::A(_) => DnsRecordType::A,
        DnsRdata::Aaaa(_) => DnsRecordType::Aaaa,
        DnsRdata::Cname(_) => DnsRecordType::Cname,
        DnsRdata::Ns(_) => DnsRecordType::Ns,
        DnsRdata::Soa { .. } => DnsRecordType::Soa,
        _ => panic!("unscripted record type"),
    };

    DnsRecord {
        name: name(owner),
        rtype,
        class: DnsClass::In,
        ttl,
        rdata,
    }
}

fn soa(zone: &str, ttl: u32) -> DnsRecord<'static> {
    let rdata = DnsRdata::Soa {
        mname: name("ns.test"),
        rname: name("admin.test"),
        serial: 1,
        refresh: 3_600,
        retry: 600,
        expire: 86_400,
        minimum: ttl,
    };

    record(zone, ttl, rdata)
}

/// Header of an ordinary recursive answer to `q`.
const fn header(q: &Query<'_>, rcode: DnsRcode) -> DnsHeader {
    DnsHeader {
        id: q.msg.header().id,
        is_response: true,
        opcode: DnsOpcode::Query,
        authoritative: false,
        truncated: false,
        recursion_desired: true,
        recursion_available: true,
        authentic_data: false,
        checking_disabled: false,
        rcode,
        qdcount: 0,
        ancount: 0,
        nscount: 0,
        arcount: 0,
    }
}

fn reply(
    q: &Query<'_>,
    rcode: DnsRcode,
    answers: &[DnsRecord<'_>],
    authorities: &[DnsRecord<'_>],
    out: &mut ByteBuf<'_>,
) {
    let _ = encode_dns_message(
        header(q, rcode),
        &[q.question],
        answers,
        authorities,
        &[],
        out,
    )
    .unwrap();
}

fn resolv(search: &[&str]) -> ResolvConfig {
    let mut cfg = ResolvConfig::new();
    for &domain in search {
        let mut text = InlineStr::new();
        text.try_push_str(domain).unwrap();
        let _ = cfg.search.try_push(text).unwrap();
    }

    cfg
}

async fn join2<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let mut a = pin!(a);
    let mut b = pin!(b);
    let (mut ra, mut rb) = (None, None);
    poll_fn(move |cx| {
        if ra.is_none()
            && let Poll::Ready(v) = a.as_mut().poll(cx)
        {
            ra = Some(v);
        }

        if rb.is_none()
            && let Poll::Ready(v) = b.as_mut().poll(cx)
        {
            rb = Some(v);
        }

        if ra.is_some() && rb.is_some() {
            Poll::Ready((ra.take().unwrap(), rb.take().unwrap()))
        } else {
            Poll::Pending
        }
    })
    .await
}

async fn join8<T>(run: impl AsyncFn(usize) -> T) -> [T; 8] {
    let quad = async |i| join2(join2(run(i), run(i + 1)), join2(run(i + 2), run(i + 3))).await;
    let (((r0, r1), (r2, r3)), ((r4, r5), (r6, r7))) = join2(quad(0), quad(4)).await;
    [r0, r1, r2, r3, r4, r5, r6, r7]
}

fn parse_query(packet: &[u8], server: u16, tcp: bool) -> Option<Query<'_>> {
    let msg = DnsMessage::parse(packet).ok()?;
    let question = msg.questions().next()?;
    Some(Query {
        server,
        tcp,
        msg,
        question,
        copies: Cell::new(1),
        pause_ms: Cell::new(0),
    })
}

/// Runs `client` against `SERVERS` nameservers that answer with whatever `respond` writes.
/// Nothing is sent when `respond` writes nothing.
fn run<R, C>(
    prop: &mut PropRng,
    resolv: ResolvConfig,
    tune: impl FnOnce(&mut ResolverConfig),
    respond: R,
    client: C,
) -> Outcome
where
    R: Fn(&Query<'_>, &mut ByteBuf<'_>) + 'static,
    C: for<'r, 'a> AsyncFnOnce(Client<'r, 'a>) -> Outcome + 'static,
{
    run_tasks(prop, resolv, tune, respond, [client])
}

/// [`run`] for several clients that share a resolver, each in a task of its own.
fn run_tasks<R, C, const N: usize>(
    prop: &mut PropRng,
    resolv: ResolvConfig,
    tune: impl FnOnce(&mut ResolverConfig),
    respond: R,
    clients: [C; N],
) -> Outcome
where
    R: Fn(&Query<'_>, &mut ByteBuf<'_>) + 'static,
    C: for<'r, 'a> AsyncFnOnce(Client<'r, 'a>) -> Outcome + 'static,
{
    let mut map = map_sim_memory(8 * 1024 * 1024).map_err(|_| "map")?;
    let mut arena = map.arena();
    let mut cfg = SimConfig::new(Seed::from_u64(prop.next_u64()), SERVERS + 1, 1);
    cfg.profile = SwarmProfile::healthy();
    cfg.io_bufs_per_shard = 16;
    cfg.net.max_sockets = 64;
    let mut sim = SimEngine::new_in(&mut arena, cfg).map_err(|_| "sim")?;

    let respond: &R = arena.alloc_val(respond).map_err(|_| "arena")?;
    let done: &Cell<Option<Outcome>> = arena.alloc_val(Cell::new(None)).map_err(|_| "arena")?;
    let mut resolv = resolv;
    for server in 0..SERVERS {
        let (udp, addr) = sim.bind_udp_socket(server, 53).map_err(|_| "udp")?;
        let (tcp, _) = sim.bind_tcp_listener(server, 53).map_err(|_| "tcp")?;
        let _ = resolv.nameservers.try_push(addr);
        let (ctx, pool) = sim
            .shard_handles(server, ShardId::new(0))
            .ok_or("handles")?;

        let _ = sim.spawn_on(server, ShardId::new(0), async move {
            while done.get().is_none() {
                let rx = pool.acquire_one().unwrap();
                let dl = ctx.deadline_in(Duration::from_millis_saturating(10));
                let (res, rx) = ctx.recv_from_peer(&udp, rx, Some(dl)).await;
                let Ok((_, peer)) = res else { continue };
                let Some(q) = parse_query(rx.as_slice(), server, false) else {
                    continue;
                };

                let mut tx = pool.acquire_one().unwrap();
                tx.clear();
                tx.write_with(|out| respond(&q, out));
                if tx.as_slice().is_empty() {
                    continue;
                }

                for _ in 0..q.copies.get() {
                    tx = ctx.send_to(&udp, peer, tx, None).await.1;
                }
            }

            let _ = ctx.close_raw(udp.into_raw(), None).await;
        });

        let frame_mem = arena
            .alloc_uninit::<u8>(2 + MAX_TCP_REPLY)
            .map_err(|_| "arena")?;
        let _ = sim.spawn_on(server, ShardId::new(0), async move {
            while done.get().is_none() {
                let dl = ctx.deadline_in(Duration::from_millis_saturating(10));
                let Ok(conn) = ctx.accept(&tcp, Some(dl)).await else {
                    continue;
                };

                let dl = Some(ctx.deadline_in(Duration::from_millis_saturating(500)));
                let mut stream = carbyne_io::StreamBuf::new(pool.acquire_one().unwrap());
                while matches!(decode_dns_tcp_frame(stream.readable()), Ok(None)) {
                    if !matches!(ctx.recv_into_stream(&conn, &mut stream, dl).await, Ok(n) if n > 0)
                    {
                        break;
                    }
                }

                if let Ok(Some((frame, _))) = decode_dns_tcp_frame(stream.readable())
                    && let Some(q) = parse_query(frame, server, true)
                {
                    let mut frame = ByteBuf::from_uninit_slice(&mut *frame_mem);
                    {
                        let mut raw = [MaybeUninit::<u8>::uninit(); MAX_TCP_REPLY];
                        let mut body = ByteBuf::from_uninit_slice(&mut raw);
                        respond(&q, &mut body);
                        let _ = encode_dns_tcp_frame(body.as_bytes(), &mut frame).unwrap();
                    }

                    for chunk in frame.as_bytes().chunks(pool.buf_size()) {
                        let mut tx = pool.acquire_one().unwrap();
                        tx.clear();
                        tx.write_with(|out| out.put_slice(chunk).map(|_| ()))
                            .unwrap();
                        let _ = ctx.send_all(&conn, tx, dl).await;
                        let pause = Duration::from_millis_saturating(q.pause_ms.take());
                        let _ = ctx.sleep(pause).await;
                    }
                }

                let _ = ctx.close_raw(conn.into_raw(), None).await;
            }

            let _ = ctx.close_raw(tcp.into_raw(), None).await;
        });
    }

    let mut rcfg = ResolverConfig::from_resolv(resolv);
    rcfg.per_attempt_timeout = Duration::from_millis_saturating(200);
    tune(&mut rcfg);
    let mut rng = SecureRng::from_seed(Seed::from_u64(prop.next_u64()));
    let resolver = arena
        .carve_dns_resolver(rcfg, b"", 32, &mut rng)
        .map_err(|_| "resolver")?;
    let resolver: &_ = arena.alloc_val(resolver).map_err(|_| "arena")?;
    let registry = Registry::new_in(&mut arena, RegistryConfig::new("dns", 1));
    let telemetry = registry
        .and_then(Registry::finish)
        .map_err(|_| "registry")?;
    resolver.observe(telemetry.claim(ShardId::new(0)).ok_or("claim")?);
    let (ctx, pool) = sim
        .shard_handles(CLIENT, ShardId::new(0))
        .ok_or("handles")?;
    // Scenarios that run several lookups at once outgrow the inline task slab.
    let tasks = arena
        .carve_task_pool(u32::try_from(N).unwrap())
        .map_err(|_| "arena")?;
    let running = arena.alloc_val(Cell::new(N)).map_err(|_| "arena")?;
    let running: &Cell<usize> = running;
    for client in clients {
        let sockets = sim.socket_factory(CLIENT);
        let rng = RefCell::new(rng.fork());
        let task = async move {
            let io = DnsIo::new(ctx, &sockets, pool);
            let res = client(Client {
                resolver,
                io: &io,
                rng,
                telemetry,
            })
            .await;
            running.set(running.get() - 1);
            if res.is_err() || (running.get() == 0 && done.get().is_none()) {
                done.set(Some(res));
            }
        };
        ctx.spawn_from_pool(&tasks, task)
            .map_err(|_| "spawn")?
            .detach();
    }

    // `spawn_on` is what schedules the shard's first poll.
    let _ = sim.spawn_on(CLIENT, ShardId::new(0), async {});

    let _ = sim.run_until(Instant::from_nanos(60_000_000_000), 2_000_000);
    done.get().unwrap_or(Err("client never finished"))?;
    let stats = resolver.stats();
    let results = [
        stats.cache_misses,
        stats.cache_hits,
        stats.cache_neg_hits,
        stats.merged_lookups,
        stats.cache_fail_hits,
    ];
    ensure(
        [0, 1, 2, 3, 4].map(|result| telemetry.total(DNS_CACHE_LOOKUPS, [result])) == results
            && telemetry.total(DNS_DROPPED_REPLIES, []) == stats.spoofed_or_corrupt_dropped,
        "metrics differ from the resolver's own counts",
    )?;
    ensure(
        pool.available() == pool.capacity(),
        "lookup leaked an I/O buffer",
    )
}

/// Lookups that share a socket must not consume each other's replies.
fn concurrent_lookups(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |_| {},
        |q, out| {
            let host = q.question.name.as_str().as_bytes()[1] - b'0';
            let ip = Ipv4Addr::new(10, 0, 0, host);
            let answer = record(q.question.name.as_str(), 60, DnsRdata::A(ip));
            reply(q, DnsRcode::NoError, &[answer], &[], out);
        },
        async |c| {
            let ((a, b), (d, e)) = join2(
                join2(c.a("h1.test"), c.a("h2.test")),
                join2(c.a("h3.test"), c.a("h4.test")),
            )
            .await;
            for (res, host) in [(&a, 1), (&b, 2), (&d, 3), (&e, 4)] {
                ensure(only(res, Ipv4Addr::new(10, 0, 0, host)), "wrong answer")?;
            }

            ensure(c.stats().retries == 0, "a reply went to the wrong lookup")
        },
    )
}

/// RFC 2308 §2.2: CNAME plus SOA is NODATA for the alias, and is cached under the alias.
fn cname_nodata_is_cached(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |_| {},
        |q, out| {
            let cname = record("www.test", 60, DnsRdata::Cname(name("app.test")));
            let answers = if q.is("www.test") { &[cname][..] } else { &[] };
            reply(q, DnsRcode::NoError, answers, &[soa("test", 60)], out);
        },
        async |c| {
            for _ in 0..3 {
                ensure(
                    c.aaaa("www.test").await == Err(DnsError::NoRecords),
                    "expected NODATA",
                )?;
            }

            ensure(c.stats().udp_queries == 1, "NODATA was not cached")
        },
    )
}

/// An alias whose target the server left out is chased, then cached under the alias.
fn chased_cname_negative_is_cached(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |_| {},
        |q, out| {
            if q.is("www.test") {
                let cname = record("www.test", 60, DnsRdata::Cname(name("gone.test")));
                reply(q, DnsRcode::NoError, &[cname], &[], out);
            } else {
                reply(q, DnsRcode::NxDomain, &[], &[soa("test", 60)], out);
            }
        },
        async |c| {
            for _ in 0..3 {
                ensure(
                    c.a("www.test").await == Err(DnsError::NxDomain),
                    "expected NXDOMAIN",
                )?;
            }

            ensure(c.stats().udp_queries == 2, "alias was not cached")
        },
    )
}

/// RFC 6891 §7: a server without EDNS answers FORMERR, often with no question section.
fn formerr_without_question(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |cfg| cfg.edns_udp_size = Some(1_232),
        |q, out| {
            if q.edns_size().is_some() {
                header(q, DnsRcode::FormErr).encode(out).unwrap();
            } else {
                let answer = record("app.test", 60, DnsRdata::A(APP_IP));
                reply(q, DnsRcode::NoError, &[answer], &[], out);
            }
        },
        async |c| {
            ensure(only(&c.a("app.test").await, APP_IP), "lookup failed")?;
            ensure(c.stats().udp_queries == 2, "expected one plain-DNS retry")
        },
    )
}

/// The advertised EDNS size must fit the receive buffer.
fn edns_size_fits_buffer(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |cfg| cfg.edns_udp_size = Some(4_096),
        |q, out| {
            // Fill the reply to the advertised size, padding with a TXT record.
            let answer = record("app.test", 60, DnsRdata::A(APP_IP));
            let pad = [0u8; 4_096];
            let limit = usize::from(q.edns_size().unwrap()).min(out.capacity());
            let fixed = 12 + 14 + 24 + 20;
            let filler = DnsRecord {
                name: name("app.test"),
                rtype: DnsRecordType::Other(999),
                class: DnsClass::In,
                ttl: 60,
                rdata: DnsRdata::Unknown {
                    rtype: 999,
                    data: &pad[..limit - fixed],
                },
            };
            let _ = encode_dns_message(
                header(q, DnsRcode::NoError),
                &[q.question],
                &[answer, filler],
                &[],
                &[],
                out,
            )
            .unwrap();
        },
        async |c| {
            ensure(only(&c.a("app.test").await, APP_IP), "reply was cut short")?;
            ensure(c.stats().retries == 0, "reply was cut short")
        },
    )
}

/// RFC 5452 §9.3: a burst of forged replies moves the query to TCP instead of failing it.
fn forged_replies_move_to_tcp(prop: &mut PropRng) -> Outcome {
    for forgery in 0..5 {
        let mut cfg = resolv(&[]);
        cfg.attempts = 1;
        run(
            prop,
            cfg,
            |_| {},
            move |q, out| {
                let mut hdr = header(q, DnsRcode::NoError);
                let mut question = q.question;
                let mut ip = APP_IP;
                if !q.tcp {
                    match forgery {
                        0 => hdr.id ^= 1,
                        1 => hdr.is_response = false,
                        2 => hdr.opcode = DnsOpcode::Status,
                        3 => question.name = name("other.test"),
                        _ => question.qtype = DnsRecordType::Aaaa,
                    }

                    ip = Ipv4Addr::new(6, 6, 6, 6);
                    q.copies.set(20);
                }

                let answer = record("app.test", 60, DnsRdata::A(ip));
                let _ = encode_dns_message(hdr, &[question], &[answer], &[], &[], out).unwrap();
            },
            async |c| {
                ensure(
                    only(&c.a("app.test").await, APP_IP),
                    "a forged reply was believed or failed the lookup",
                )
            },
        )?;
    }

    Ok(())
}

/// A cached answer needs no query slot.
fn cache_hit_while_slots_are_full(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |cfg| cfg.max_concurrent_queries = 1,
        |q, out| {
            if q.is("app.test") {
                let answer = record("app.test", 60, DnsRdata::A(APP_IP));
                reply(q, DnsRcode::NoError, &[answer], &[], out);
            }
        },
        async |c| {
            ensure(only(&c.a("app.test").await, APP_IP), "first lookup failed")?;
            let (slow, cached) = join2(c.a("silent.test"), c.a("app.test")).await;
            ensure(slow == Err(DnsError::Timeout), "expected a timeout")?;
            ensure(only(&cached, APP_IP), "cache hit needed a query slot")
        },
    )
}

/// RFC 2308 §5: NXDOMAIN covers every type of the name.
fn nxdomain_covers_all_types(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&["corp.test"]),
        |_| {},
        |q, out| reply(q, DnsRcode::NxDomain, &[], &[soa("test", 60)], out),
        async |c| {
            ensure(
                c.a("gone.test.").await == Err(DnsError::NxDomain)
                    && c.aaaa("gone.test.").await == Err(DnsError::NxDomain),
                "expected NXDOMAIN",
            )?;
            ensure(c.stats().udp_queries == 1, "AAAA was asked again")
        },
    )
}

/// RFC 6761 §6.3/§6.4 and RFC 7686 §2: these names never reach a nameserver.
fn special_use_names_stay_local(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&["corp.test"]),
        |_| {},
        |q, out| {
            let answer = record(q.question.name.as_str(), 60, DnsRdata::A(APP_IP));
            reply(q, DnsRcode::NoError, &[answer], &[], out);
        },
        async |c| {
            let loopback = [
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ];
            for host in ["localhost", "LocalHost.", "db.localhost"] {
                ensure(
                    c.both(host)
                        .await
                        .is_ok_and(|ips| ips.as_slice() == loopback),
                    "localhost is not loopback",
                )?;
            }

            for host in ["x.onion", "x.invalid", "a.b.onion."] {
                ensure(
                    c.a(host).await == Err(DnsError::NxDomain),
                    "special-use name resolved",
                )?;
            }

            ensure(c.stats().udp_queries == 0, "special-use name was sent")
        },
    )
}

/// Docker Compose service names are single labels that may contain `_`.
fn underscore_service_names(prop: &mut PropRng) -> Outcome {
    let zone = |q: &Query<'_>, out: &mut ByteBuf<'_>| {
        let owner = q.question.name;
        let answer = record(owner.as_str(), 60, DnsRdata::A(APP_IP));
        reply(q, DnsRcode::NoError, &[answer], &[], out);
    };
    run(
        prop,
        resolv(&[]),
        |_| {},
        zone,
        async |c| ensure(only(&c.a("my_service").await, APP_IP), "bare name failed"),
    )?;
    run(
        prop,
        resolv(&["corp.test"]),
        |_| {},
        zone,
        async |c| {
            ensure(
                only(&c.a("my_service").await, APP_IP),
                "searched name failed",
            )
        },
    )
}

/// A referral from a server that does not recurse says nothing about the name.
fn lame_referral_fails_over(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |_| {},
        |q, out| {
            if q.server == 0 {
                let mut hdr = header(q, DnsRcode::NoError);
                hdr.recursion_available = false;
                let ns = record("test", 60, DnsRdata::Ns(name("ns.test")));
                let _ = encode_dns_message(hdr, &[q.question], &[], &[ns], &[], out).unwrap();
            } else {
                let answer = record("app.test", 60, DnsRdata::A(APP_IP));
                reply(q, DnsRcode::NoError, &[answer], &[], out);
            }
        },
        async |c| {
            ensure(
                only(&c.a("app.test").await, APP_IP),
                "referral was believed",
            )
        },
    )
}

/// An empty answer from a server that recurses, or that owns the name, is NODATA.
fn empty_answer_is_believed(prop: &mut PropRng) -> Outcome {
    for authoritative in [false, true] {
        run(
            prop,
            resolv(&[]),
            |_| {},
            move |q, out| {
                let mut hdr = header(q, DnsRcode::NoError);
                hdr.authoritative = authoritative;
                hdr.recursion_available = !authoritative;
                let _ = encode_dns_message(hdr, &[q.question], &[], &[], &[], out).unwrap();
            },
            async |c| {
                let res = c.a("app.test").await;
                ensure(res == Err(DnsError::NoRecords), "expected NODATA")?;
                ensure(c.stats().udp_queries == 1, "NODATA was not believed")
            },
        )?;
    }

    Ok(())
}

/// Short names go through the search list first, and only NXDOMAIN moves on to the next domain.
fn search_list_order(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&["one.test", "two.test"]),
        |_| {},
        |q, out| {
            if ["app.two.test", "half.two.test", "db.host"].map(|h| q.is(h)) != [false; 3] {
                let answer = record(q.question.name.as_str(), 60, DnsRdata::A(APP_IP));
                reply(q, DnsRcode::NoError, &[answer], &[], out);
            } else if q.is("half.one.test") {
                reply(q, DnsRcode::NoError, &[], &[soa("test", 60)], out);
            } else {
                reply(q, DnsRcode::NxDomain, &[], &[soa(".", 60)], out);
            }
        },
        async |c| {
            ensure(only(&c.a("app").await, APP_IP), "second domain not tried")?;
            ensure(c.stats().udp_queries == 2, "wrong candidates for app")?;
            ensure(only(&c.a("db.host").await, APP_IP), "dotted name failed")?;
            ensure(c.stats().udp_queries == 3, "dotted name was searched first")?;
            ensure(
                c.a("app.").await == Err(DnsError::NxDomain),
                "absolute name was searched",
            )?;
            ensure(c.stats().udp_queries == 4, "wrong candidates for app.")?;
            ensure(
                c.a("half").await == Err(DnsError::NoRecords),
                "NODATA did not end the search",
            )?;
            ensure(c.stats().udp_queries == 5, "wrong candidates for half")
        },
    )
}

/// Aliases that arrive one reply at a time are followed up to a limit, using the cache.
fn alias_chains_end(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |_| {},
        |q, out| {
            // x and y point at each other, w points at the address, and a starts a long chain.
            let mut next = *b"_.test";
            next[0] = match q.question.name.as_str().as_bytes()[0] {
                b'x' => b'y',
                b'y' => b'x',
                b'w' => b'v',
                other => other + 1,
            };
            let rdata = if q.is("v.test") {
                DnsRdata::A(APP_IP)
            } else {
                DnsRdata::Cname(name(core::str::from_utf8(&next).unwrap()))
            };
            let answer = record(q.question.name.as_str(), 60, rdata);
            reply(q, DnsRcode::NoError, &[answer], &[], out);
        },
        async |c| {
            ensure(
                c.a("x.test").await == Err(DnsError::CnameLoop),
                "loop not reported",
            )?;
            ensure(c.stats().udp_queries == 2, "loop was followed again")?;
            ensure(
                c.a("a.test").await == Err(DnsError::CnameLoop),
                "long chain not reported",
            )?;
            let sent = 2 + 1 + MAX_CNAME_DEPTH as u64;
            ensure(c.stats().udp_queries == sent, "wrong chain limit")?;
            ensure(only(&c.a("v.test").await, APP_IP), "address failed")?;
            ensure(only(&c.a("w.test").await, APP_IP), "alias failed")?;
            ensure(
                c.stats().udp_queries == sent + 2,
                "alias target was not taken from the cache",
            )
        },
    )
}

/// `options use-vc` keeps every query on TCP.
fn use_vc_sends_no_udp(prop: &mut PropRng) -> Outcome {
    let mut cfg = resolv(&[]);
    cfg.use_vc = true;
    run(
        prop,
        cfg,
        |_| {},
        |q, out| {
            let answer = record("app.test", 60, DnsRdata::A(APP_IP));
            reply(q, DnsRcode::NoError, &[answer], &[], out);
        },
        async |c| {
            ensure(only(&c.a("app.test").await, APP_IP), "TCP lookup failed")?;
            ensure(c.stats().udp_queries == 0, "query was sent over UDP")
        },
    )
}

/// RFC 6891 §6.1.3: BADVERS is split between the header and the OPT record, so a reader of the
/// header alone sees success.
fn badvers_retries_without_edns(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |cfg| cfg.edns_udp_size = Some(1_232),
        |q, out| {
            let opt = DnsRecord {
                name: DnsName::root(),
                rtype: DnsRecordType::Opt,
                class: DnsClass::In,
                ttl: 0,
                rdata: DnsRdata::Opt {
                    udp_payload_size: 1_232,
                    extended_rcode: 1,
                    version: 0,
                    dnssec_ok: false,
                    data: &[],
                },
            };
            let refused = q.edns_size().is_some() || q.is("never.test");
            let extra = if refused { &[opt][..] } else { &[] };
            let ip = if refused {
                Ipv4Addr::new(6, 6, 6, 6)
            } else {
                APP_IP
            };
            let answer = record(q.question.name.as_str(), 60, DnsRdata::A(ip));
            let hdr = header(q, DnsRcode::NoError);
            let _ = encode_dns_message(hdr, &[q.question], &[answer], &[], extra, out).unwrap();
        },
        async |c| {
            ensure(only(&c.a("app.test").await, APP_IP), "lookup failed")?;
            ensure(c.stats().udp_queries == 2, "expected one plain-DNS retry")?;
            ensure(
                c.a("never.test").await == Err(DnsError::ServerFailure(DnsRcode::Other(16))),
                "BADVERS was believed",
            )
        },
    )
}

/// An address given as text answers only lookups of its own family.
fn ip_literals_match_their_family(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |_| {},
        |_, _| {},
        async |c| {
            let v6 = [IpAddr::V6(Ipv6Addr::LOCALHOST)];
            for host in ["::1", "[::1]"] {
                ensure(
                    c.aaaa(host).await.is_ok_and(|ips| ips.as_slice() == v6),
                    "IPv6 literal failed",
                )?;
                ensure(
                    c.a(host).await == Err(DnsError::NoRecords),
                    "IPv6 literal answered an A lookup",
                )?;
            }

            ensure(only(&c.both("10.0.0.77").await, APP_IP), "IPv4 literal")
        },
    )
}

/// Only address types can be written to an IP list.
fn other_types_are_rejected(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |_| {},
        |q, out| reply(q, DnsRcode::NoError, &[], &[soa("test", 60)], out),
        async |c| {
            let mut rng = c.rng.borrow_mut().fork();
            let mut out = Ips::new();
            let res = c
                .resolver
                .resolve_typed(c.io, &mut rng, "app.test", DnsRecordType::Txt, &mut out)
                .await;
            ensure(
                res.is_err() && res != Err(DnsError::NoRecords),
                "TXT lookup claimed there are no records",
            )?;
            ensure(c.stats().udp_queries == 0, "TXT query was sent")
        },
    )
}

/// No lookup outlives `total_timeout`, however many retries are left or lookups queue ahead.
fn total_timeout_bounds_lookups(prop: &mut PropRng) -> Outcome {
    const LIMIT_MS: u64 = 300;
    let starts = [(); 4].map(|()| u64::from(prop.next_u32() % 300));
    run(
        prop,
        resolv(&["corp.test"]),
        |cfg| {
            cfg.total_timeout = Some(Duration::from_millis_saturating(LIMIT_MS));
            cfg.resolv.attempts = 5;
        },
        |_, _| {},
        async move |c| {
            let lookup = async |start: u64| {
                c.sleep_ms(start).await;
                let begin = c.io.ctx.now().as_nanos();
                let res = c.both("app.test").await;
                let took_ms = (c.io.ctx.now().as_nanos() - begin) / 1_000_000;
                ensure(res == Err(DnsError::Timeout), "lookup did not time out")?;
                ensure(took_ms >= LIMIT_MS, "lookup gave up early")?;
                ensure(took_ms <= LIMIT_MS + 5, "lookup outlived total_timeout")
            };

            let ((a, b), (d, e)) = join2(
                join2(lookup(starts[0]), lookup(starts[1])),
                join2(lookup(starts[2]), lookup(starts[3])),
            )
            .await;
            a.and(b).and(d).and(e)?;
            // In 300 ms, each lookup has time for two queries of up to 200 ms for each type.
            ensure(c.stats().udp_queries <= 16, "queried after the deadline")
        },
    )
}

/// Every server is asked before any is asked again, after a random delay.
fn rounds_are_spaced_out(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |cfg| {
            cfg.resolv.attempts = 3;
            cfg.initial_backoff = Duration::from_millis_saturating(400);
            cfg.max_backoff = Duration::from_millis_saturating(400);
        },
        |_, _| {},
        async |c| {
            let begin = c.io.ctx.now().as_nanos();
            ensure(
                c.a("app.test").await == Err(DnsError::Timeout),
                "expected a timeout",
            )?;
            let took_ms = (c.io.ctx.now().as_nanos() - begin) / 1_000_000;
            ensure(c.stats().udp_queries == 6, "wrong number of queries")?;
            ensure(c.stats().retries == 5, "wrong number of retries")?;
            // Six queries take 200 ms each, with two delays of up to 400 ms between rounds.
            ensure(took_ms > 1_200, "no delay between rounds")?;
            ensure(took_ms <= 2_000, "delay is too long")
        },
    )
}

/// A server that is down costs a round trip, not a timeout.
fn closed_port_fails_over_at_once(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |cfg| {
            cfg.per_attempt_timeout = Duration::from_secs_saturating(30);
            if let Some(first) = cfg.resolv.nameservers.as_mut_slice().first_mut() {
                *first = SimNet::node_addr(0, 5_353);
            }
        },
        |q, out| {
            let answer = record("app.test", 60, DnsRdata::A(APP_IP));
            reply(q, DnsRcode::NoError, &[answer], &[], out);
        },
        async |c| {
            ensure(only(&c.a("app.test").await, APP_IP), "lookup failed")?;
            ensure(c.stats().udp_queries == 2, "wrong number of queries")?;
            let limit = Instant::from_nanos(1_000_000_000);
            ensure(c.io.ctx.now() < limit, "waited for a closed port")
        },
    )
}

/// Dropping a lookup closes its socket. The simulator runs out of sockets if not.
fn dropped_lookups_close_their_sockets(prop: &mut PropRng) -> Outcome {
    let use_vc = prop.next_u32().is_multiple_of(2);
    let waits = [(); 100].map(|()| u64::from(prop.next_u32() % 3_000));
    run(
        prop,
        resolv(&[]),
        move |cfg| cfg.resolv.use_vc = use_vc,
        |q, out| {
            if !q.is("silent.test") {
                let answer = record("app.test", 60, DnsRdata::A(APP_IP));
                reply(q, DnsRcode::NoError, &[answer], &[], out);
            }
        },
        async move |c| {
            for us in waits {
                let wait = c.io.ctx.sleep(Duration::from_micros_saturating(us));
                let _ = race(c.both("silent.test"), wait).await;
            }

            ensure(only(&c.a("app.test").await, APP_IP), "sockets leaked")
        },
    )
}

/// A burst for one name sends one query and needs one slot, even when the answer is not cacheable.
fn identical_lookups_share_a_query(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |cfg| {
            cfg.max_concurrent_queries = 1;
            cfg.resolv.attempts = 1;
        },
        |q, out| match q.question.name.as_str() {
            "app.test" => {
                let answer = record("app.test", 0, DnsRdata::A(APP_IP));
                reply(q, DnsRcode::NoError, &[answer], &[], out);
            }
            "gone.test" => reply(q, DnsRcode::NxDomain, &[], &[], out),
            _ => reply(q, DnsRcode::ServFail, &[], &[], out),
        },
        async |c| {
            let mut found = Ips::new();
            let _ = found.try_push(IpAddr::V4(APP_IP));
            for (hosts, queries, expected) in [
                (["app.test", "App.Test"], 1, Ok(found)),
                (["gone.test", "gone.test."], 1, Err(DnsError::NxDomain)),
                // Both servers are asked.
                (
                    ["bad.test", "bad.test"],
                    2,
                    Err(DnsError::ServerFailure(DnsRcode::ServFail)),
                ),
            ] {
                let before = c.stats();
                let got = join8(async |i| c.a(hosts[i % 2]).await).await;
                let after = c.stats();
                ensure(got.iter().all(|res| *res == expected), "wrong answer")?;
                ensure(
                    after.udp_queries - before.udp_queries == queries,
                    "a burst was not merged",
                )?;
                ensure(
                    after.merged_lookups - before.merged_lookups == 7,
                    "wrong merge count",
                )?;
            }

            Ok(())
        },
    )
}

/// Lookups beyond `max_merged_lookups` send their own queries.
fn merging_is_bounded(prop: &mut PropRng) -> Outcome {
    let limit = prop.next_u32() % 9;
    run(
        prop,
        resolv(&[]),
        move |cfg| {
            cfg.max_concurrent_queries = 8;
            cfg.max_merged_lookups = limit;
        },
        |q, out| {
            let answer = record("app.test", 0, DnsRdata::A(APP_IP));
            reply(q, DnsRcode::NoError, &[answer], &[], out);
        },
        async move |c| {
            let got = join8(async |_| c.a("app.test").await).await;
            ensure(got.iter().all(|res| only(res, APP_IP)), "wrong answer")?;
            let merged = u64::from(limit.min(7));
            ensure(c.stats().merged_lookups == merged, "wrong merge count")?;
            ensure(c.stats().udp_queries == 8 - merged, "wrong query count")
        },
    )
}

/// Lookups that start, overlap, and are dropped at random still answer everyone else, and free
/// what they held.
fn merged_lookups_survive_cancellation(prop: &mut PropRng) -> Outcome {
    const NAMES: [&str; 3] = ["h1.test", "h2.test", "h3.test"];
    let plan = [(); 8].map(|()| {
        let name = prop.next_u32() as usize % NAMES.len();
        let start = u64::from(prop.next_u32() % 4);
        let cancel_after = prop
            .next_u32()
            .is_multiple_of(2)
            .then(|| u64::from(prop.next_u32() % 6));
        (name, start, cancel_after)
    });
    let ip = |host: usize| Ipv4Addr::new(10, 0, 0, u8::try_from(host + 1).unwrap());
    run(
        prop,
        resolv(&[]),
        |cfg| {
            cfg.max_concurrent_queries = 3;
            cfg.max_merged_lookups = 7;
        },
        move |q, out| {
            let host = NAMES.iter().position(|n| q.is(n)).unwrap();
            let answer = record(NAMES[host], 0, DnsRdata::A(ip(host)));
            reply(q, DnsRcode::NoError, &[answer], &[], out);
        },
        async move |c| {
            let results = join8(async |i| {
                let (host, start, cancel_after) = plan[i];
                c.sleep_ms(start).await;
                let lookup = c.a(NAMES[host]);
                let Some(ms) = cancel_after else {
                    return ensure(only(&lookup.await, ip(host)), "wrong answer");
                };

                match race(lookup, c.sleep_ms(ms)).await {
                    Either::Left(res) => ensure(only(&res, ip(host)), "wrong answer"),
                    Either::Right(()) => Ok(()),
                }
            })
            .await;
            results.into_iter().collect::<Outcome>()?;

            let before = c.stats();
            let again = join8(async |i| only(&c.a(NAMES[i % 3]).await, ip(i % 3))).await;
            ensure(again == [true; 8], "a dropped lookup kept a slot")?;
            ensure(
                c.stats().merged_lookups - before.merged_lookups == 5,
                "a dropped lookup kept its flight",
            )
        },
    )
}

/// A lookup that joined late does not time out early with the one it followed.
fn late_follower_keeps_its_deadline(prop: &mut PropRng) -> Outcome {
    let awake = Cell::new(false);
    run(
        prop,
        resolv(&[]),
        |cfg| {
            cfg.total_timeout = Some(Duration::from_millis_saturating(300));
            cfg.per_attempt_timeout = Duration::from_millis_saturating(30);
            cfg.resolv.attempts = 20;
        },
        move |q, out| {
            awake.set(awake.get() || q.is("wake.test"));
            if awake.get() {
                let answer = record(q.question.name.as_str(), 60, DnsRdata::A(APP_IP));
                reply(q, DnsRcode::NoError, &[answer], &[], out);
            }
        },
        async |c| {
            let early = c.a("app.test");
            let late = async {
                c.sleep_ms(200).await;
                c.a("app.test").await
            };
            let wake = async {
                c.sleep_ms(350).await;
                c.a("wake.test").await
            };
            let ((early, late), wake) = join2(join2(early, late), wake).await;
            ensure(only(&wake, APP_IP), "server did not wake")?;
            ensure(early == Err(DnsError::Timeout), "expected a timeout")?;
            ensure(only(&late, APP_IP), "follower lost its remaining time")
        },
    )
}

/// Nor does it wait longer than its own limit when the one it follows may go on.
fn follower_times_out_before_its_leader(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |cfg| {
            cfg.total_timeout = Some(Duration::from_millis_saturating(300));
            cfg.max_concurrent_queries = 1;
            cfg.resolv.attempts = 9;
        },
        |_, _| {},
        async |c| {
            let begin = c.io.ctx.now().as_nanos();
            let started_at = async |ms| {
                c.sleep_ms(ms).await;
                let res = c.a("app.test").await;
                (res, (c.io.ctx.now().as_nanos() - begin) / 1_000_000)
            };
            // Once the first is dropped, the second leads and the third follows it.
            let (_, (second, third)) = join2(
                race(c.a("app.test"), c.sleep_ms(100)),
                join2(started_at(60), started_at(30)),
            )
            .await;
            ensure(second == (Err(DnsError::Timeout), 360), "wrong leader end")?;
            ensure(third == (Err(DnsError::Timeout), 330), "wrong follower end")
        },
    )
}

/// A lookup that is kept but no longer polled does not hang identical ones.
fn stalled_leader_is_given_up_on(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |cfg| cfg.resolv.attempts = 3,
        |q, out| {
            let answer = record("app.test", 60, DnsRdata::A(APP_IP));
            reply(q, DnsRcode::NoError, &[answer], &[], out);
        },
        async |c| {
            let mut stalled = pin!(c.a("app.test"));
            let started = poll_fn(|cx| Poll::Ready(stalled.as_mut().poll(cx).is_pending())).await;
            ensure(started, "lookup did not wait")?;
            let begin = c.io.ctx.now().as_nanos();
            ensure(only(&c.a("app.test").await, APP_IP), "follower failed")?;
            let waited_ms = (c.io.ctx.now().as_nanos() - begin) / 1_000_000;
            // Three attempts of 200 ms at each of two servers.
            ensure(waited_ms >= 1_200, "gave up on a leader that may answer")?;
            ensure(only(&stalled.await, APP_IP), "stalled lookup failed")
        },
    )
}

/// A and AAAA are asked for at once, unless `single_request` is set.
fn both_families_are_asked_at_once(prop: &mut PropRng) -> Outcome {
    let single_request = prop.next_u32().is_multiple_of(2);
    run(
        prop,
        resolv(&[]),
        move |cfg| {
            cfg.resolv.attempts = 1;
            cfg.resolv.single_request = single_request;
        },
        |_, _| {},
        async move |c| {
            let begin = c.io.ctx.now().as_nanos();
            let res = c.both("app.test").await;
            let took_ms = (c.io.ctx.now().as_nanos() - begin) / 1_000_000;
            ensure(res == Err(DnsError::Timeout), "expected a timeout")?;
            ensure(c.stats().udp_queries == 4, "wrong number of queries")?;
            // Each type waits 200 ms for each of two servers.
            let expected = if single_request { 800 } else { 400 };
            ensure(took_ms == expected, "wrong overlap")
        },
    )
}

/// IPv4 addresses come first, whichever reply arrives first.
fn ipv4_comes_first(prop: &mut PropRng) -> Outcome {
    let late = if prop.next_u32().is_multiple_of(2) {
        DnsRecordType::A
    } else {
        DnsRecordType::Aaaa
    };
    run(
        prop,
        resolv(&[]),
        |_| {},
        move |q, out| {
            if q.question.qtype != late || q.server != 0 {
                reply_app(q, 60, out);
            }
        },
        async |c| {
            let res = join2(c.both("app.test"), c.both("app.test")).await;
            ensure(both_families(&res.0), "wrong addresses")?;
            ensure(res.0 == res.1, "merged lookup got another answer")?;
            ensure(c.stats().udp_queries == 3, "wrong number of queries")?;
            ensure(both_families(&c.both("app.test").await), "wrong cache")
        },
    )
}

/// Both types are found even if there is only room to ask for one at a time.
fn both_families_fit_one_slot(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&["corp.test"]),
        |cfg| cfg.max_concurrent_queries = 1,
        |q, out| {
            if q.is("app.corp.test") {
                reply(q, DnsRcode::NxDomain, &[], &[], out);
            } else {
                reply_app(q, 60, out);
            }
        },
        async |c| {
            ensure(both_families(&c.both("app").await), "an address is missing")?;
            ensure(c.stats().retries == 0, "a query was sent twice")
        },
    )
}

/// Answers over TCP only, with a reply that is too large for one I/O buffer.
fn reply_large(q: &Query<'_>, ttl: u32, out: &mut ByteBuf<'_>) {
    if !q.tcp {
        let mut truncated = header(q, DnsRcode::NoError);
        truncated.truncated = true;
        let _ = encode_dns_message(truncated, &[q.question], &[], &[], &[], out).unwrap();
        return;
    }

    let answer = app_record(q, ttl);
    let padding = DnsRecord {
        rtype: DnsRecordType::Txt,
        rdata: DnsRdata::Txt(&[0; 7_000]),
        ..answer
    };
    reply(q, DnsRcode::NoError, &[padding, answer], &[], out);
}

/// Large replies that arrive together are put together one after the other, and none is asked for
/// again. Lookups that are dropped give up their turn.
fn large_replies_take_turns(prop: &mut PropRng) -> Outcome {
    // Pairs of tasks that need the buffer at the same time, one pair after the other.
    let clients = [0, 1, 2, 3, 4, 5, 6, 7].map(|client: u64| {
        async move |c: Client<'_, '_>| {
            c.sleep_ms(client / 2 * 1_000).await;
            let begin = c.io.ctx.now();
            if client.is_multiple_of(2) {
                let hold = c.a("hold.test");
                if client == 2 {
                    let _ = race(hold, c.sleep_ms(80)).await;
                } else {
                    ensure(only(&hold.await, APP_IP), "a lookup failed")?;
                }
            } else {
                // This asks the nameserver that is not busy with `hold.test`.
                c.sleep_ms(20).await;
                let _ = race(c.a("wait.test"), c.sleep_ms(20)).await;
                ensure(
                    only(&c.a("small.test").await, APP_IP),
                    "a small reply had to wait",
                )?;
                ensure(only(&c.a("wait.test").await, APP_IP), "a lookup failed")?;
                let took = c.io.ctx.now().saturating_duration_since(begin);
                ensure(took.as_nanos() >= 80_000_000, "did not have to wait")?;
            }

            ensure(c.stats().retries == 0, "a reply was thrown away")
        }
    });
    run_tasks(
        prop,
        resolv(&[]),
        |cfg| {
            cfg.resolv.rotate = true;
            cfg.per_attempt_timeout = Duration::from_secs_saturating(5);
            cfg.max_concurrent_queries = 2;
        },
        |q, out| {
            if q.is("small.test") {
                return reply_app(q, 0, out);
            }

            reply_large(q, 0, out);
            if q.is("hold.test") {
                q.pause_ms.set(100);
            }
        },
        clients,
    )
}

/// A nameserver that stops halfway through a large reply holds up other lookups only until its own
/// time is up. If the lookup that waits for it is not even polled, the others give up in time, and
/// do not blame their nameservers.
fn stalled_large_reply_is_given_up_on(prop: &mut PropRng) -> Outcome {
    for polled in [true, false] {
        run(
            prop,
            resolv(&[]),
            |cfg| {
                cfg.resolv.rotate = true;
                cfg.resolv.attempts = 1;
            },
            |q, out| {
                reply_large(q, 0, out);
                if q.is("stuck.test") && q.server == 0 {
                    q.pause_ms.set(1_000);
                }
            },
            async move |c| {
                let mut stuck = pin!(c.a("stuck.test"));
                for _ in 0..50 {
                    let _ = race(stuck.as_mut(), c.sleep_ms(1)).await;
                }

                let begin = c.io.ctx.now();
                let took_ms = || {
                    let took = c.io.ctx.now().saturating_duration_since(begin);
                    took.as_nanos() / 1_000_000
                };
                if polled {
                    let app = async { (c.a("app.test").await, took_ms()) };
                    let (stuck, (app, app_took)) = join2(stuck, app).await;
                    ensure(
                        only(&stuck, APP_IP) && only(&app, APP_IP),
                        "a lookup failed",
                    )?;
                    ensure(app_took >= 100, "did not have to wait")?;
                    return ensure(c.stats().retries == 1, "a reply was thrown away");
                }

                ensure(c.a("app.test").await.is_err(), "two lookups had the buffer")?;
                // Two queries over TCP take 200 ms each, after a round trip over UDP.
                ensure((400..450).contains(&took_ms()), "waited too long")?;
                stuck.set(c.a("app.test"));
                ensure(only(&stuck.await, APP_IP), "blamed the nameserver")
            },
        )?;
    }

    Ok(())
}

/// Both replies are too large for one I/O buffer, and arrive at about the same time.
fn both_families_in_large_replies(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        // Asks a different server for each type.
        |cfg| cfg.resolv.rotate = true,
        |q, out| reply_large(q, 60, out),
        async |c| {
            ensure(
                both_families(&c.both("app.test").await),
                "an address is missing",
            )
        },
    )
}

/// An NXDOMAIN for A ends the lookup, even if nobody answers for AAAA.
fn nxdomain_does_not_wait_for_aaaa(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |_| {},
        |q, out| {
            if q.question.qtype == DnsRecordType::A {
                reply(q, DnsRcode::NxDomain, &[], &[], out);
            }
        },
        async |c| {
            let begin = c.io.ctx.now().as_nanos();
            let res = c.both("gone.test").await;
            let took_ms = (c.io.ctx.now().as_nanos() - begin) / 1_000_000;
            ensure(res == Err(DnsError::NxDomain), "expected NXDOMAIN")?;
            ensure(took_ms < 200, "waited for the AAAA reply")
        },
    )
}

/// Both types resolve in the same search domain: the first where the name exists.
fn both_families_share_a_search_domain(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&["one.test", "two.test"]),
        |cfg| cfg.resolv.attempts = 1,
        |q, out| {
            let host = q.question.name.as_str();
            let is_a = q.question.qtype == DnsRecordType::A;
            match (host, is_a) {
                ("gone.one.test", _)
                // RFC 4074 §4.2: a broken server denies names that have no AAAA record.
                | ("v4only.one.test" | "slow.one.test" | "empty.one.test", false) => {
                    reply(q, DnsRcode::NxDomain, &[], &[soa("one.test", 60)], out);
                }
                ("slow.one.test", true) => {}
                ("empty.one.test" | "failing.one.test", true) => {
                    reply(q, DnsRcode::NoError, &[], &[soa("one.test", 60)], out);
                }
                ("failing.one.test", false) => reply(q, DnsRcode::ServFail, &[], &[], out),
                _ => reply_app(q, 60, out),
            }
        },
        async |c| {
            ensure(both_families(&c.both("gone").await), "search stopped early")?;
            ensure(
                only(&c.both("v4only").await, APP_IP),
                "search domains mixed",
            )?;
            for (host, err) in [
                ("slow", DnsError::Timeout),
                ("empty", DnsError::NoRecords),
                ("failing", DnsError::ServerFailure(DnsRcode::ServFail)),
            ] {
                ensure(c.both(host).await == Err(err), "wrong error")?;
            }

            Ok(())
        },
    )
}

/// Each lookup is reported under the name given, and each query under the nameserver asked.
fn lookups_and_queries_are_reported(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&["corp.test"]),
        |cfg| cfg.resolv.attempts = 1,
        |q, out| {
            let is_a = q.question.qtype == DnsRecordType::A;
            match q.question.name.as_str() {
                "app.test" if q.server == 0 => {}
                "late.corp.test" | "gone.test" if is_a => {
                    reply(q, DnsRcode::NxDomain, &[], &[soa("test", 60)], out);
                }
                "late.corp.test" | "gone.test" | "silent.test" => {}
                "empty.test" => reply(q, DnsRcode::NoError, &[], &[soa("test", 60)], out),
                "bad.test" => reply(q, DnsRcode::ServFail, &[], &[], out),
                "big.test" if !q.tcp => {
                    let mut hdr = header(q, DnsRcode::NoError);
                    hdr.truncated = true;
                    let _ = encode_dns_message(hdr, &[q.question], &[], &[], &[], out).unwrap();
                }
                _ => reply_app(q, 60, out),
            }
        },
        async |c| {
            for _ in 0..2 {
                ensure(only(&c.a("app.test").await, APP_IP), "lookup failed")?;
            }

            // Nobody answers for the AAAA record of `late.corp.test`, but its A record settles
            // that the next name must be tried. That query does not count, and later ones do.
            ensure(both_families(&c.both("late").await), "search failed")?;
            ensure(
                c.both("gone.test.").await == Err(DnsError::NxDomain),
                "expected NXDOMAIN",
            )?;
            let _ = c.a("empty.test").await;
            let _ = c.a("bad.test").await;
            let _ = c.a("big.test").await;
            let _ = c.a("10.9.8.7").await;
            let _ = c.a("localhost").await;
            let wait = c.io.ctx.sleep(Duration::from_millis_saturating(50));
            let _ = race(c.both("silent.test"), wait).await;

            for (labels, count) in [
                ("dns_question_name=\"app.test\",otel", 2.0),
                ("dns_question_name=\"late\",otel", 1.0),
                (
                    "dns_question_name=\"gone.test.\",error_type=\"host_not_found\"",
                    1.0,
                ),
                (
                    "dns_question_name=\"empty.test\",error_type=\"no_data\"",
                    1.0,
                ),
                (
                    "dns_question_name=\"bad.test\",error_type=\"server_failure\"",
                    1.0,
                ),
                ("dns_question_name=\"big.test\",otel", 1.0),
                ("dns_question_name=\"localhost\",otel", 1.0),
                (
                    "dns_question_name=\"silent.test\",error_type=\"aborted\"",
                    1.0,
                ),
                ("", 9.0),
            ] {
                let got = c.sample("dns_lookup_duration_seconds_count", labels);
                ensure((count..=count).contains(&got), "wrong count of lookups")?;
            }

            for (server, labels, count) in [
                (1, "\"udp\",otel", 6.0),
                (1, "\"tcp\",otel", 1.0),
                (1, "\"udp\",error_type=\"timeout\"", 1.0),
                (1, "\"udp\",error_type=\"server_failure\"", 1.0),
                (1, "\"udp\",error_type=\"aborted\"", 2.0),
                (2, "\"udp\",otel", 1.0),
                (2, "\"udp\",error_type=\"server_failure\"", 1.0),
                (0, "", 13.0),
            ] {
                let mut start = InlineStr::<128>::new();
                if server > 0 {
                    write!(
                        start,
                        "server_address=\"10.0.0.{server}\",server_port=\"53\",network_transport={labels}"
                    )
                    .unwrap();
                }

                let got = c.sample("carbyne_dns_query_duration_seconds_count", start.as_str());
                ensure((count..=count).contains(&got), "wrong count of queries")?;
            }

            // The first lookup waited 200 ms for the first server, and the last was dropped.
            for (metric, labels, seconds) in [
                ("dns_lookup_duration", "dns_question_name=\"app.test\"", 0.2),
                (
                    "dns_lookup_duration",
                    "dns_question_name=\"silent.test\"",
                    0.05,
                ),
                ("carbyne_dns_query_duration", "", 0.3),
            ] {
                let mut name = InlineStr::<64>::new();
                write!(name, "{metric}_seconds_sum").unwrap();
                let got = c.sample(name.as_str(), labels);
                ensure((seconds..seconds + 0.02).contains(&got), "wrong duration")?;
            }

            Ok(())
        },
    )
}

/// Looks `host` up, and counts the queries that takes.
async fn counted(c: &Client<'_, '_>, host: &str) -> (Result<Ips, DnsError>, u64) {
    let before = c.stats().udp_queries;
    let res = c.a(host).await;
    (res, c.stats().udp_queries - before)
}

/// RFC 9520 §3.2: a name that no nameserver can resolve is not asked about again for a while, and
/// for twice as long each time it fails again.
fn failures_are_held(prop: &mut PropRng) -> Outcome {
    for failure in [
        DnsError::ServerFailure(DnsRcode::ServFail),
        DnsError::ServerFailure(DnsRcode::Refused),
        DnsError::Timeout,
        DnsError::CnameLoop,
    ] {
        let healthy = Cell::new(false);
        run(
            prop,
            resolv(&[]),
            |cfg| {
                cfg.resolv.attempts = 1;
                cfg.fail_max_ttl = Duration::from_secs_saturating(3);
            },
            move |q, out| {
                healthy.set(healthy.get() || q.is("heal.test"));
                if healthy.get() || q.question.qtype == DnsRecordType::Aaaa {
                    // A TTL of zero, so that every lookup shows whether it may send queries.
                    return reply_app(q, 0, out);
                }

                match failure {
                    DnsError::ServerFailure(rcode) => reply(q, rcode, &[], &[], out),
                    DnsError::CnameLoop => {
                        let owner = q.question.name.as_str();
                        let alias = record(owner, 60, DnsRdata::Cname(name(owner)));
                        reply(q, DnsRcode::NoError, &[alias], &[], out);
                    }
                    _ => {}
                }
            },
            async move |c| {
                for hold_ms in [1_000, 2_000, 3_000, 3_000] {
                    ensure(
                        counted(&c, "app.test").await == (Err(failure), 2),
                        "expected a failure",
                    )?;
                    c.sleep_ms(hold_ms - 10).await;
                    ensure(
                        counted(&c, "App.Test").await == (Err(failure), 0),
                        "asked again too soon",
                    )?;
                    c.sleep_ms(10).await;
                }

                ensure(c.aaaa("app.test").await.is_ok(), "AAAA was held back")?;
                ensure(c.a("heal.test").await.is_ok(), "another name was held back")?;
                let (res, sent) = counted(&c, "app.test").await;
                ensure(only(&res, APP_IP) && sent == 1, "held for too long")?;
                ensure(
                    c.stats().cache_fail_hits == 4,
                    "wrong count of held failures",
                )
            },
        )?;
    }

    Ok(())
}

/// A lookup that runs out of time says nothing about nameservers that it did not wait for.
fn hurried_lookups_blame_nobody(prop: &mut PropRng) -> Outcome {
    // Each nameserver gets 200 ms, so the first limit cuts the second one short.
    for (limit_ms, held) in [(390, false), (500, true)] {
        run(
            prop,
            resolv(&[]),
            |cfg| {
                cfg.total_timeout = Some(Duration::from_millis_saturating(limit_ms));
                cfg.max_backoff = Duration::ZERO;
                cfg.resolv.attempts = 5;
            },
            |_, _| {},
            async move |c| {
                let (res, sent) = counted(&c, "app.test").await;
                ensure(res == Err(DnsError::Timeout), "expected a timeout")?;
                ensure(sent == if held { 3 } else { 2 }, "wrong number of queries")?;
                let (res, sent) = counted(&c, "app.test").await;
                ensure(res == Err(DnsError::Timeout), "expected a timeout again")?;
                ensure((sent == 0) == held, "blamed the wrong lookup")
            },
        )?;
    }

    Ok(())
}

/// Fails to open the sockets of some nameservers.
struct FaultySockets<'r, 'a> {
    real: &'r SimSocketFactory<'a>,
    faults: [Option<ErrorKind>; SERVERS as usize],
}

impl DnsSocketFactory for FaultySockets<'_, '_> {
    fn open_tcp(&self, version: IpVersion) -> Result<TcpConn, OsError> {
        self.real.open_tcp(version)
    }

    fn open_udp(&self, server: SocketAddr) -> Result<UdpSock, OsError> {
        for (node, fault) in (0..).zip(self.faults) {
            if let Some(kind) = fault
                && server == SimNet::node_addr(node, 53)
            {
                return Err(OsError::from_carbyne(kind));
            }
        }

        self.real.open_udp(server)
    }
}

/// Trouble on this host is no failure of the nameservers, and is over as soon as it ends.
fn local_trouble_is_not_held(prop: &mut PropRng) -> Outcome {
    const NO_ROUTE: Option<ErrorKind> = Some(ErrorKind::NetworkUnreachable);
    const NO_FD: Option<ErrorKind> = Some(ErrorKind::TooManyOpenFiles);
    const REFUSED: Option<ErrorKind> = Some(ErrorKind::ConnectionRefused);
    // Unless a fault keeps the query from being sent, both nameservers fail.
    for (faults, held) in [
        ([NO_ROUTE, None], true),
        ([None, NO_ROUTE], true),
        ([NO_ROUTE, NO_ROUTE], false),
        ([NO_FD, None], false),
        ([None, NO_FD], false),
        ([REFUSED, REFUSED], true),
    ] {
        run(
            prop,
            resolv(&[]),
            |cfg| cfg.resolv.attempts = 1,
            |q, out| reply(q, DnsRcode::ServFail, &[], &[], out),
            async move |c| {
                let real = c.io.sockets;
                let sockets = FaultySockets { real, faults };
                let io = DnsIo::new(c.io.ctx, &sockets, c.io.pool);
                let mut rng = c.rng.borrow_mut().fork();
                let mut out = Ips::new();
                let lookup = c.resolver.resolve_a(&io, &mut rng, "app.test", &mut out);
                ensure(lookup.await.is_err(), "expected a failure")?;
                let sent = counted(&c, "app.test").await.1;
                ensure(sent == if held { 0 } else { 2 }, "blamed the wrong host")
            },
        )?;
    }

    Ok(())
}

/// An alias of a name that fails is held back too, but not the last name of a chain that is only
/// too long for this resolver.
fn failures_behind_aliases_are_held(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |cfg| cfg.resolv.attempts = 1,
        |q, out| {
            let host = q.question.name.as_str();
            let hop = host.strip_prefix('n').and_then(|s| s.strip_suffix(".test"));
            match (host, hop.and_then(|s| s.parse::<u32>().ok())) {
                ("bad.test", _) => reply(q, DnsRcode::ServFail, &[], &[], out),
                ("www.test", _) => {
                    let alias = record(host, 60, DnsRdata::Cname(name("bad.test")));
                    reply(q, DnsRcode::NoError, &[alias], &[], out);
                }
                (_, Some(hop)) if hop < 9 => {
                    let mut next = InlineStr::<16>::new();
                    write!(next, "n{}.test", hop + 1).unwrap();
                    let alias = record(host, 60, DnsRdata::Cname(name(next.as_str())));
                    reply(q, DnsRcode::NoError, &[alias], &[], out);
                }
                _ => reply_app(q, 60, out),
            }
        },
        async |c| {
            let failure = Err(DnsError::ServerFailure(DnsRcode::ServFail));
            for (host, failure, queries) in [
                ("www.test", failure.clone(), 3),
                ("n0.test", Err(DnsError::CnameLoop), 9),
            ] {
                ensure(
                    counted(&c, host).await == (failure.clone(), queries),
                    "expected a failure",
                )?;
                ensure(
                    counted(&c, host).await == (failure, 0),
                    "alias was not held",
                )?;
            }

            ensure(
                counted(&c, "bad.test").await == (failure, 0),
                "target was not held",
            )?;
            ensure(
                only(&c.a("n8.test").await, APP_IP),
                "a good name was held back",
            )
        },
    )
}

/// Lookups that fail side by side count as one failure, and one that fails late does not hide an
/// answer that another got.
fn overlapping_failures_count_once(prop: &mut PropRng) -> Outcome {
    let seen = Cell::new(0u32);
    run(
        prop,
        resolv(&[]),
        |cfg| {
            cfg.resolv.attempts = 1;
            cfg.max_merged_lookups = 0;
        },
        move |q, out| {
            if q.is("bad.test") {
                reply(q, DnsRcode::ServFail, &[], &[], out);
            } else if seen.replace(seen.get() + 1) == 0 {
                // Only the first query for the other name is answered.
                reply_app(q, 60, out);
            }
        },
        async |c| {
            let got = join8(async |_| c.a("bad.test").await).await;
            ensure(got.iter().all(Result::is_err), "expected failures")?;
            c.sleep_ms(1_000).await;
            ensure(counted(&c, "bad.test").await.1 == 2, "held for too long")?;

            let got = join8(async |_| c.a("app.test").await).await;
            let answered = got.iter().filter(|res| res.is_ok()).count();
            ensure(answered == 1, "expected one answer")?;
            let (res, sent) = counted(&c, "app.test").await;
            ensure(only(&res, APP_IP) && sent == 0, "a failure hid an answer")
        },
    )
}

/// With `fail_min_ttl` at zero, every lookup asks.
fn holding_failures_can_be_turned_off(prop: &mut PropRng) -> Outcome {
    run(
        prop,
        resolv(&[]),
        |cfg| {
            cfg.resolv.attempts = 1;
            cfg.fail_min_ttl = Duration::ZERO;
        },
        |q, out| reply(q, DnsRcode::ServFail, &[], &[], out),
        async |c| {
            for _ in 0..3 {
                ensure(counted(&c, "app.test").await.1 == 2, "a failure was held")?;
            }

            Ok(())
        },
    )
}

/// Configuration with only the nameserver on `node`.
fn resolv_at(node: u16, search: &[&str]) -> ResolvConfig {
    let mut cfg = resolv(search);
    let _ = cfg.nameservers.try_push(SimNet::node_addr(node, 53));
    cfg
}

/// Looks `host` up, and switches to `resolv` once the first query is on its way.
async fn switch_midway(
    c: &Client<'_, '_>,
    host: &str,
    resolv: &ResolvConfig,
) -> Result<Ips, DnsError> {
    let mut lookup = pin!(c.a(host));
    let sent = poll_fn(|cx| Poll::Ready(lookup.as_mut().poll(cx).is_pending())).await;
    assert!(sent);
    c.resolver.set_resolv(resolv);
    lookup.await
}

/// Lookups follow a change of nameservers, and nothing the old ones say outlives them.
fn nameservers_can_change(prop: &mut PropRng) -> Outcome {
    const IPS: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 1, 1, 1), Ipv4Addr::new(10, 2, 2, 2)];
    run(
        prop,
        resolv(&[]),
        |cfg| {
            cfg.resolv = resolv_at(0, &["old.test"]);
            cfg.resolv.attempts = 5;
        },
        |q, out| match (q.question.name.as_str(), q.server) {
            ("silent.test", 0) => {}
            ("bad.test", 0) => reply(q, DnsRcode::ServFail, &[], &[], out),
            ("host.old.test" | "gone.test", 0) | ("host", _) => {
                reply(q, DnsRcode::NxDomain, &[], &[soa("test", 60)], out);
            }
            (host, server) => {
                let answer = record(host, 60, DnsRdata::A(IPS[usize::from(server)]));
                reply(q, DnsRcode::NoError, &[answer], &[], out);
            }
        },
        async |c| {
            let old = resolv_at(0, &["old.test"]);
            let new = resolv_at(1, &["new.test"]);
            let mut same = old.clone();
            same.attempts = 5;
            ensure(only(&c.a("app.test").await, IPS[0]), "wrong first answer")?;
            c.resolver.set_resolv(&same);
            ensure(counted(&c, "app.test").await.1 == 0, "forgot for no reason")?;
            c.resolver.set_resolv(&new);
            ensure(c.resolver.config().resolv == new, "config is out of date")?;
            ensure(only(&c.a("app.test").await, IPS[1]), "believed the old one")?;

            // An answer that is on its way still counts, but is not cached.
            c.resolver.set_resolv(&old);
            let res = switch_midway(&c, "late.test", &new).await;
            ensure(only(&res, IPS[0]), "lost an answer")?;
            ensure(
                only(&c.a("late.test").await, IPS[1]),
                "cached an old answer",
            )?;

            // A failure or a missing name does not count. The new search domains apply from the
            // first.
            for host in ["bad.test", "gone.test", "host"] {
                c.resolver.set_resolv(&old);
                let res = switch_midway(&c, host, &new).await;
                ensure(only(&res, IPS[1]), "gave up with the old nameserver")?;
            }

            // Lookups that start after the change do not wait for one that started before it, which
            // tries the old nameserver no more than once.
            c.resolver.set_resolv(&old);
            let begin = c.io.ctx.now();
            let later = async {
                c.sleep_ms(50).await;
                let res = c.a("silent.test").await;
                (res, c.io.ctx.now().saturating_duration_since(begin))
            };
            let (early, (late, late_took)) =
                join2(switch_midway(&c, "silent.test", &new), later).await;
            let early_took = c.io.ctx.now().saturating_duration_since(begin);
            ensure(only(&early, IPS[1]) && only(&late, IPS[1]), "wrong answer")?;
            ensure(
                late_took.as_nanos() < 100_000_000,
                "waited for an old lookup",
            )?;
            ensure(
                early_took.as_nanos() < 250_000_000,
                "kept asking the old one",
            )
        },
    )
}

type Scenario = fn(&mut PropRng) -> Outcome;

pub(crate) fn run_all(runner: &mut PropRunner) -> bool {
    let scenarios: [(&str, Scenario); 44] = [
        ("concurrent_lookups", concurrent_lookups),
        ("cname_nodata_is_cached", cname_nodata_is_cached),
        (
            "chased_cname_negative_is_cached",
            chased_cname_negative_is_cached,
        ),
        ("formerr_without_question", formerr_without_question),
        ("edns_size_fits_buffer", edns_size_fits_buffer),
        ("forged_replies_move_to_tcp", forged_replies_move_to_tcp),
        (
            "cache_hit_while_slots_are_full",
            cache_hit_while_slots_are_full,
        ),
        ("nxdomain_covers_all_types", nxdomain_covers_all_types),
        ("special_use_names_stay_local", special_use_names_stay_local),
        ("underscore_service_names", underscore_service_names),
        ("lame_referral_fails_over", lame_referral_fails_over),
        ("other_types_are_rejected", other_types_are_rejected),
        ("total_timeout_bounds_lookups", total_timeout_bounds_lookups),
        ("rounds_are_spaced_out", rounds_are_spaced_out),
        ("empty_answer_is_believed", empty_answer_is_believed),
        ("search_list_order", search_list_order),
        ("alias_chains_end", alias_chains_end),
        ("use_vc_sends_no_udp", use_vc_sends_no_udp),
        ("badvers_retries_without_edns", badvers_retries_without_edns),
        (
            "ip_literals_match_their_family",
            ip_literals_match_their_family,
        ),
        (
            "closed_port_fails_over_at_once",
            closed_port_fails_over_at_once,
        ),
        (
            "dropped_lookups_close_their_sockets",
            dropped_lookups_close_their_sockets,
        ),
        (
            "identical_lookups_share_a_query",
            identical_lookups_share_a_query,
        ),
        ("merging_is_bounded", merging_is_bounded),
        (
            "merged_lookups_survive_cancellation",
            merged_lookups_survive_cancellation,
        ),
        (
            "late_follower_keeps_its_deadline",
            late_follower_keeps_its_deadline,
        ),
        (
            "follower_times_out_before_its_leader",
            follower_times_out_before_its_leader,
        ),
        (
            "stalled_leader_is_given_up_on",
            stalled_leader_is_given_up_on,
        ),
        (
            "both_families_are_asked_at_once",
            both_families_are_asked_at_once,
        ),
        ("ipv4_comes_first", ipv4_comes_first),
        ("both_families_fit_one_slot", both_families_fit_one_slot),
        (
            "both_families_in_large_replies",
            both_families_in_large_replies,
        ),
        (
            "nxdomain_does_not_wait_for_aaaa",
            nxdomain_does_not_wait_for_aaaa,
        ),
        (
            "both_families_share_a_search_domain",
            both_families_share_a_search_domain,
        ),
        (
            "lookups_and_queries_are_reported",
            lookups_and_queries_are_reported,
        ),
        ("failures_are_held", failures_are_held),
        ("hurried_lookups_blame_nobody", hurried_lookups_blame_nobody),
        ("local_trouble_is_not_held", local_trouble_is_not_held),
        (
            "failures_behind_aliases_are_held",
            failures_behind_aliases_are_held,
        ),
        (
            "overlapping_failures_count_once",
            overlapping_failures_count_once,
        ),
        (
            "holding_failures_can_be_turned_off",
            holding_failures_can_be_turned_off,
        ),
        ("nameservers_can_change", nameservers_can_change),
        ("large_replies_take_turns", large_replies_take_turns),
        (
            "stalled_large_reply_is_given_up_on",
            stalled_large_reply_is_given_up_on,
        ),
    ];

    let mut ok = true;
    for (label, scenario) in scenarios {
        ok &= runner.check(label, 4, 0, scenario).is_ok();
    }

    ok
}
