#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(clippy::cast_possible_truncation)]

use core::mem::MaybeUninit;
use core::num::{NonZeroU16, NonZeroU32};

use carbyne_alloc::{Align, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_cli::{
    Align as ColAlign, AnsiColor, AnsiWriter, BorderStyle, CliArgs, CliError, ColorMode,
    ConfigSource, FlagSpec, FromCliValue, LayeredConfig, ParseOutcome, SemVerError, Style, Version,
    VersionReq, cli_args, cli_commands, cli_value, format_error, format_progress_bar,
    format_sparkline, render_table, strip_ansi, visible_display_width,
};
use carbyne_collections::InlineVec;
use carbyne_encoding::yaml::YamlLimits;
use carbyne_net::{IpAddr, IpNet, Ipv4Addr, SocketAddr};
use carbyne_path::PathSlice;
use carbyne_rand::Seed;
use carbyne_sys::{ProcessArgs, invariant};
use carbyne_time::Duration;

carbyne_sys::entry!(main);

#[allow(clippy::too_many_lines)]
fn test_semver() {
    // SemVer 2.0.0 Section 11 canonical precedence chain:
    // 1.0.0-alpha < 1.0.0-alpha.1 < 1.0.0-alpha.beta < 1.0.0-beta < 1.0.0-beta.2
    // < 1.0.0-beta.11 < 1.0.0-rc.1 < 1.0.0
    let chain = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.1.0",
        "2.0.0",
    ];

    for w in chain.windows(2) {
        let a = Version::parse(w[0]).unwrap();
        let b = Version::parse(w[1]).unwrap();
        invariant!(a < b, "SemVer 2.0.0 precedence order");
        invariant!(b > a, "SemVer 2.0.0 reverse order");
    }

    // Build metadata ignored in precedence & Eq, preserved in exact_eq and formatting.
    let v1 = Version::parse("1.0.0-alpha+001").unwrap();
    let v2 = Version::parse("1.0.0-alpha+20130313144700").unwrap();
    invariant!(v1 == v2, "build metadata ignored in Eq/Ord");
    invariant!(!v1.exact_eq(&v2), "exact_eq distinguishes build metadata");
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 64];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    let _ = v2.format_into(&mut buf).unwrap();

    invariant!(
        buf.as_bytes() == b"1.0.0-alpha+20130313144700",
        "format round-trip"
    );

    // Invalid SemVer inputs must be rejected strictly.
    let bad = [
        "",
        "1.2",
        "01.2.3",
        "1.02.3",
        "1.2.03",
        "v1.2.3",
        "1.2.3-",
        "1.2.3+",
        "1.2.3-01",
        "1.2.3-alpha..1",
        "1.2.3+build..1",
        "1.2.3.4",
    ];

    for s in bad {
        invariant!(Version::parse(s).is_err(), "invalid SemVer rejected");
    }

    invariant!(
        Version::parse("01.0.0") == Err(SemVerError::LeadingZero),
        "leading zero error"
    );

    // VersionReq: Caret, Tilde, Ranges, Wildcards, Pre-release gating.
    let caret_major = VersionReq::parse("^1.2.3").unwrap();
    invariant!(
        caret_major.matches(&Version::parse("1.2.3").unwrap()),
        "^1.2.3 exact"
    );

    invariant!(
        caret_major.matches(&Version::parse("1.9.9").unwrap()),
        "^1.2.3 minor bump"
    );

    invariant!(
        !caret_major.matches(&Version::parse("2.0.0").unwrap()),
        "^1.2.3 blocks 2.0.0"
    );

    invariant!(
        !caret_major.matches(&Version::parse("1.2.2").unwrap()),
        "^1.2.3 blocks lower"
    );

    invariant!(
        !caret_major.matches(&Version::parse("1.3.0-alpha.1").unwrap()),
        "caret blocks prerelease unless opted in"
    );

    let caret_zero_minor = VersionReq::parse("^0.2.3").unwrap();
    invariant!(
        caret_zero_minor.matches(&Version::parse("0.2.9").unwrap()),
        "^0.2.3 patch"
    );

    invariant!(
        !caret_zero_minor.matches(&Version::parse("0.3.0").unwrap()),
        "^0.2.3 blocks 0.3.0"
    );

    let caret_zero_patch = VersionReq::parse("^0.0.3").unwrap();
    invariant!(
        caret_zero_patch.matches(&Version::parse("0.0.3").unwrap()),
        "^0.0.3 exact"
    );

    invariant!(
        !caret_zero_patch.matches(&Version::parse("0.0.4").unwrap()),
        "^0.0.3 blocks 0.0.4"
    );

    let tilde = VersionReq::parse("~1.2.3").unwrap();
    invariant!(
        tilde.matches(&Version::parse("1.2.9").unwrap()),
        "~1.2.3 patch"
    );

    invariant!(
        !tilde.matches(&Version::parse("1.3.0").unwrap()),
        "~1.2.3 blocks 1.3.0"
    );

    let range = VersionReq::parse(">=1.2.0, <2.0.0").unwrap();
    invariant!(
        range.matches(&Version::parse("1.2.0").unwrap()),
        "range lower"
    );

    invariant!(
        range.matches(&Version::parse("1.99.0").unwrap()),
        "range mid"
    );

    invariant!(
        !range.matches(&Version::parse("2.0.0").unwrap()),
        "range upper excl"
    );

    let wild = VersionReq::parse("1.2.*").unwrap();
    invariant!(wild.matches(&Version::parse("1.2.0").unwrap()), "1.2.* low");
    invariant!(
        wild.matches(&Version::parse("1.2.42").unwrap()),
        "1.2.* high"
    );

    invariant!(
        !wild.matches(&Version::parse("1.3.0").unwrap()),
        "1.2.* mismatch"
    );

    let pre_req = VersionReq::parse(">=1.2.3-alpha.1, <1.2.4").unwrap();
    invariant!(
        pre_req.matches(&Version::parse("1.2.3-alpha.2").unwrap()),
        "prerelease allowed on matching m.m.p"
    );

    invariant!(
        !pre_req.matches(&Version::parse("1.2.4-alpha.1").unwrap()),
        "prerelease blocked on other m.m.p"
    );

    // Regression: `0.*` must only match `0.x.y`, whereas `*` matches any major version.
    let zero_wild = VersionReq::parse("0.*").unwrap();
    invariant!(
        zero_wild.matches(&Version::parse("0.1.0").unwrap()),
        "0.* matches 0.1.0"
    );

    invariant!(
        !zero_wild.matches(&Version::parse("1.0.0").unwrap()),
        "0.* must not match 1.0.0"
    );

    let any_wild = VersionReq::parse("*").unwrap();
    invariant!(
        any_wild.matches(&Version::parse("0.1.0").unwrap())
            && any_wild.matches(&Version::parse("99.0.0").unwrap()),
        "* matches any major version"
    );
}

fn test_ansi_and_render(args: &ProcessArgs) {
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 4096];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);

    // TrueColor + bold + underline writer.
    let style = Style::new()
        .fg(AnsiColor::Rgb(10, 200, 255))
        .bg(AnsiColor::Ansi256(235))
        .bold()
        .underline();
    {
        let mut w = AnsiWriter::new(&mut buf, true);
        w.write_styled(style, "hello").unwrap();
    }

    invariant!(
        buf.as_bytes() == b"\x1b[1;4;38;2;10;200;255;48;5;235mhello\x1b[0m",
        "TrueColor + SGR sequence"
    );

    invariant!(
        visible_display_width(core::str::from_utf8(buf.as_bytes()).unwrap()) == 5,
        "ANSI escapes have 0 visible width"
    );

    // strip_ansi removes CSI & OSC sequences cleanly.
    let mut stripped_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut stripped = ByteBuf::from_uninit_slice(&mut stripped_raw);
    let _ = strip_ansi(b"\x1b]0;title\x07\x1b[31mRED\x1b[0m ok", &mut stripped).unwrap();
    invariant!(stripped.as_bytes() == b"RED ok", "strip_ansi CSI + OSC");

    // ColorMode policy
    invariant!(ColorMode::Always.resolve(args, false), "Always");
    invariant!(!ColorMode::Never.resolve(args, true), "Never");

    // Unicode wide characters in visible_display_width ("日本" = 4 columns)
    invariant!(visible_display_width("日本") == 4, "CJK double-width");
    invariant!(
        visible_display_width("\x1b[32m日本\x1b[0m!") == 5,
        "styled CJK width"
    );

    // Table renderer with ANSI-styled cells + CJK + right alignment.
    buf.clear();
    let headers = ["Name", "Score"];
    let row0 = ["\x1b[32malpha\x1b[0m", "42"];
    let row1 = ["日本", "1000"];
    let table_rows: [&[&str]; 2] = [&row0, &row1];
    let aligns = [ColAlign::Left, ColAlign::Right];
    let n = render_table(
        &headers,
        &table_rows,
        &aligns,
        BorderStyle::UnicodeBox,
        &mut buf,
    )
    .unwrap();
    let tbl = core::str::from_utf8(buf.as_bytes()).unwrap();
    invariant!(n == tbl.len() && n > 0, "table rendered");

    invariant!(
        tbl.contains("┌───────┬───────┐\n"),
        "unicode box top rule exact width"
    );

    invariant!(
        tbl.contains("│ 日本  │  1000 │\n"),
        "CJK width + right align exact"
    );

    invariant!(
        tbl.contains("│ \x1b[32malpha\x1b[0m │    42 │\n"),
        "ANSI cell aligned by visible width"
    );

    // Markdown table
    buf.clear();
    let _ = render_table(
        &headers,
        &table_rows,
        &aligns,
        BorderStyle::Markdown,
        &mut buf,
    )
    .unwrap();
    let md = core::str::from_utf8(buf.as_bytes()).unwrap();

    invariant!(
        md.contains("| ----- | ----: |\n"),
        "markdown alignment separator"
    );

    // ProgressBar (Unicode 1/8 block + ASCII)
    buf.clear();
    let _ = format_progress_bar(50, 100, 10, true, &mut buf).unwrap();
    invariant!(
        core::str::from_utf8(buf.as_bytes()).unwrap() == "[█████     ]  50%",
        "unicode progress bar 50%"
    );

    buf.clear();
    let _ = format_progress_bar(100, 100, 8, false, &mut buf).unwrap();
    invariant!(
        buf.as_bytes() == b"[########] 100%",
        "ascii progress bar 100%"
    );

    // Sparkline
    buf.clear();
    let _ = format_sparkline(&[0, 1, 2, 3, 4, 5, 6, 7], true, &mut buf).unwrap();
    invariant!(
        core::str::from_utf8(buf.as_bytes()).unwrap() == "▁▂▃▄▅▆▇█",
        "unicode sparkline 8 levels"
    );

    buf.clear();
    let _ = format_sparkline(&[0, 1, 2, 3, 4, 5, 6, 7], false, &mut buf).unwrap();
    invariant!(buf.as_bytes() == b"._-:=+*#", "ascii sparkline 8 levels");
}

fn test_layered_config(args: &ProcessArgs) {
    let mut map = MemoryMap::new(512 * 1024, args).unwrap();
    let mut root = map.arena();
    let mut arena = root.split(256 * 1024, Align::of::<u128>()).unwrap();
    let mut scratch = root.split(128 * 1024, Align::of::<u128>()).unwrap();

    let mut cfg = LayeredConfig::new_in(&mut arena, 32).unwrap();

    // Layer 0: Defaults
    cfg.set_default("server.host", "127.0.0.1").unwrap();
    cfg.set_default("server.port", "8080").unwrap();
    cfg.set_default("server.addr", "127.0.0.1:8080").unwrap();
    cfg.set_default("server.data_dir", "var/lib/carbyne")
        .unwrap();
    cfg.set_default("server.timeout", "5s").unwrap();
    cfg.set_default("app.debug", "false").unwrap();
    cfg.set_default("app.version", "1.0.0").unwrap();

    invariant!(
        cfg.get_ip("server.host") == Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "LayeredConfig::get_ip"
    );

    invariant!(
        cfg.get_socket_addr("server.addr")
            == Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)),
        "LayeredConfig::get_socket_addr"
    );

    invariant!(
        cfg.get_path("server.data_dir")
            .is_some_and(|p| p.as_bytes() == b"var/lib/carbyne"),
        "LayeredConfig::get_path"
    );

    // Layer 1: TOML file overrides host & port
    let toml_doc = b"\
[server]
host = \"0.0.0.0\"
port = 9000
timeout = \"15s\"
[app]
version = \"2.3.4-rc.1\"
";
    cfg.load_toml(toml_doc, &mut arena, &mut scratch).unwrap();

    // Layer 2: YAML 1.2 overrides debug & adds worker count
    let yaml_doc = b"\
app:
  debug: true
workers: 16
";
    cfg.load_yaml(yaml_doc, YamlLimits::DEFAULT, &mut arena, &mut scratch)
        .unwrap();

    // Layer 3: Env overrides server.port via APP_SERVER__PORT
    let env_pairs: &[(&[u8], &[u8])] = &[
        (b"OTHER_VAR", b"ignored"),
        (b"APP_SERVER__PORT", b"9443"),
        (b"APP_WORKERS", b"32"),
    ];

    cfg.load_env_pairs(env_pairs, "APP_", &mut arena).unwrap();

    // Layer 4: CLI overrides workers
    cfg.set_cli("workers", "64").unwrap();

    // Attempting to re-apply a default MUST NOT clobber higher-precedence layers!
    cfg.set_default("workers", "1").unwrap();

    // Verify winning values AND exact provenance!
    let e_host = cfg.get_entry("server.host").unwrap();
    invariant!(
        e_host.value == "0.0.0.0" && e_host.source == ConfigSource::FileToml,
        "host from TOML"
    );

    let e_port = cfg.get_entry("server.port").unwrap();
    invariant!(
        e_port.value == "9443" && e_port.source == ConfigSource::Env,
        "port from Env"
    );

    let e_workers = cfg.get_entry("workers").unwrap();
    invariant!(
        e_workers.value == "64" && e_workers.source == ConfigSource::Cli,
        "workers from CLI"
    );

    let e_debug = cfg.get_entry("app.debug").unwrap();
    invariant!(
        cfg.get_bool("app.debug") == Some(true) && e_debug.source == ConfigSource::FileYaml,
        "debug from YAML"
    );

    invariant!(cfg.get_u64("server.port") == Some(9443), "typed u64");
    invariant!(
        cfg.get_duration("server.timeout") == Duration::from_secs(15),
        "typed duration"
    );

    invariant!(
        cfg.get_semver("app.version") == Some(Version::parse("2.3.4-rc.1").unwrap()),
        "typed semver"
    );

    // Existing FlagSpec sanity check (100% backwards-compatible)
    let f = FlagSpec::option(1, Some(b'p'), "port", "NUM", "listen port");
    invariant!(f.long == "port", "existing FlagSpec API intact");
}

cli_value! {
    /// Serialization format
    #[value(value_name = "FMT")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    enum OutputFormat {
        #[default]
        Text,
        Json,
        #[value(name = "yml", alias = "yaml")]
        Yaml,
        FastOpt,
    }
}

fn parse_even_u16(bytes: &[u8]) -> Option<u16> {
    let v = carbyne_cli::parse_u16(bytes)?;
    (v % 2 == 0).then_some(v)
}

cli_args! {
    /// TLS configuration options
    #[derive(Debug, PartialEq, Eq)]
    struct TlsOpts<'a> {
        /// Enable TLS
        #[arg(flag)]
        tls: bool,

        /// Certificate chain PEM path
        #[arg(repeat, long = "cert", value_name = "PEM")]
        certs: InlineVec<PathSlice<'a>, 3>,
    }
}

cli_args! {
    /// Network tuning options
    #[derive(Debug, PartialEq, Eq)]
    struct NetOpts {
        /// Listen address
        #[arg(opt)]
        bind: Option<SocketAddr>,

        /// Allowed CIDR prefix
        #[arg(opt)]
        allow_cidr: Option<IpNet>,

        /// Worker count
        #[arg(short = 'w', default = NonZeroU16::MIN, default_display = "1")]
        workers: NonZeroU16,
    }
}

cli_args! {
    /// Start the service
    #[derive(Debug, PartialEq, Eq)]
    struct ServeArgs<'a> {
        /// Listen port (must be even)
        #[arg(short = 'p', parser = parse_even_u16, expected = "even u16", default = 8080)]
        port: u16,

        /// Output format
        #[arg(short = 'f', default = OutputFormat::Text, default_display = "text")]
        format: OutputFormat,

        /// Raw keyword field name
        #[arg(default = "http", long = "type")]
        r#type: &'a str,

        /// Internal secret debug flag
        #[arg(flag, hidden)]
        debug_secret: bool,

        /// Flattened TLS options (with lifetime)
        #[arg(flatten)]
        tls_opts: TlsOpts<'a>,

        /// Flattened network options (without lifetime)
        #[arg(flatten)]
        net_opts: NetOpts,
    }
}

cli_args! {
    /// Apply database schema migrations
    #[derive(Debug, PartialEq, Eq)]
    struct MigrateArgs {
        /// Preview without applying
        #[arg(flag)]
        dry_run: bool,

        /// Target version
        #[arg(opt)]
        target: Option<Version>,
    }
}

cli_commands! {
    #[derive(Debug, PartialEq, Eq)]
    enum DbAction {
        /// Apply pending migrations
        Migrate(MigrateArgs),

        /// Verify schema integrity
        Check,
    }
}

cli_args! {
    /// Database maintenance commands
    #[derive(Debug, PartialEq, Eq)]
    struct DbArgs {
        /// Database connection timeout
        #[arg(default = Duration::from_secs_saturating(5), default_display = "5s")]
        timeout: Duration,

        #[arg(subcommand)]
        action: DbAction,
    }
}

cli_commands! {
    #[derive(Debug, PartialEq, Eq)]
    enum RootCmd<'a> {
        /// Start the HTTP/TLS service
        #[command(alias = "s")]
        Serve(ServeArgs<'a>),

        /// Database tools
        Db(DbArgs),

        /// Show node status
        #[command(version = "1.2.3")]
        Status,

        /// Hidden diagnostic command
        #[command(hidden, name = "diag")]
        HiddenDiag,
    }
}

cli_args! {
    /// Carbyne cluster control CLI
    ///
    /// Extra detailed paragraph ignored in single-line `--help` summary.
    #[command(name = "carbyne-ctl", version = "2.3.4")]
    #[derive(Debug, PartialEq, Eq)]
    struct RootCli<'a> {
        /// Verbosity level
        #[arg(count, short = 'v')]
        verbose: u8,

        /// Suppress non-error output
        #[arg(flag, short = 'q')]
        quiet: bool,

        /// Short-only tag
        #[arg(opt, short = 'X', long = "")]
        short_only: Option<&'a str>,

        #[arg(subcommand)]
        cmd: RootCmd<'a>,
    }
}

cli_args! {
    /// Copy tool with required, optional, and variadic positionals
    #[derive(Debug, PartialEq, Eq)]
    struct CopyCli<'a> {
        /// Required target host (overrides `-h` short flag)
        #[arg(short = 'h')]
        host: &'a str,

        /// Signed byte offset
        #[arg(short = 'o', default = 0i64)]
        offset: i64,

        /// Primary input path
        #[arg(pos)]
        input: PathSlice<'a>,

        /// Optional output path
        #[arg(pos, opt)]
        output: Option<PathSlice<'a>>,

        /// Extra trailing arguments
        #[arg(pos, repeat, value_name = "EXTRA")]
        extras: InlineVec<&'a str, 2>,
    }
}

cli_args! {
    /// Optional subcommand & typed value coverage
    #[derive(Debug, PartialEq, Eq)]
    struct TypedCli<'a> {
        #[arg(opt)]
        u8_v: Option<u8>,
        #[arg(opt)]
        u32_nz: Option<NonZeroU32>,
        #[arg(opt)]
        i16_v: Option<i16>,
        #[arg(opt)]
        b_v: Option<bool>,
        #[arg(opt)]
        raw: Option<&'a [u8]>,
        #[arg(opt)]
        ip: Option<IpAddr>,
        #[arg(opt)]
        seed: Option<Seed>,
        #[arg(opt)]
        req: Option<VersionReq>,
        #[arg(subcommand)]
        cmd: Option<DbAction>,
    }
}

#[allow(clippy::too_many_lines)]
fn test_declarative_cli() {
    // 1. `cli_value!` auto kebab-case, custom name, aliases, and EXPECTED string.
    invariant!(
        OutputFormat::EXPECTED == "one of: text, json, yml, fast-opt",
        "cli_value EXPECTED"
    );
    invariant!(OutputFormat::VALUE_NAME == "FMT", "cli_value VALUE_NAME");
    invariant!(
        OutputFormat::from_cli_value(b"fast-opt") == Some(OutputFormat::FastOpt),
        "cli_value PascalCase -> kebab-case"
    );
    invariant!(
        OutputFormat::from_cli_value(b"yml") == Some(OutputFormat::Yaml)
            && OutputFormat::from_cli_value(b"yaml") == Some(OutputFormat::Yaml),
        "cli_value name + alias"
    );
    invariant!(
        OutputFormat::from_cli_value(b"xml").is_none(),
        "cli_value rejects unknown"
    );

    // 2. Full root + flattened (with & without lifetime) + subcommand alias + counters + repeatable InlineVec.
    let parsed = RootCli::parse_slice(&[
        b"carbyne-ctl",
        b"-vvq",
        b"-X",
        b"abc",
        b"s",
        b"--port=9000",
        b"-f",
        b"yaml",
        b"--type",
        b"h2",
        b"--tls",
        b"--cert",
        b"a.pem",
        b"--cert=b.pem",
        b"--bind",
        b"127.0.0.1:8443",
        b"--allow-cidr",
        b"10.0.0.0/8",
        b"-w4",
        b"--debug-secret",
    ])
    .unwrap();

    let ParseOutcome::Parsed(root) = parsed else {
        invariant!(false, "expected Parsed root");
        return;
    };

    invariant!(root.verbose == 2 && root.quiet, "clustered counter + flag");
    invariant!(root.short_only == Some("abc"), "short-only option");
    match root.cmd {
        RootCmd::Serve(s) => {
            invariant!(s.port == 9000, "custom parser even u16");
            invariant!(s.format == OutputFormat::Yaml, "cli_value alias");
            invariant!(s.r#type == "h2", "raw ident r#type -> --type");
            invariant!(s.debug_secret, "hidden flag still parsed");
            invariant!(s.tls_opts.tls, "flattened tls flag");
            invariant!(s.tls_opts.certs.len() == 2, "repeatable InlineVec len");
            invariant!(
                s.tls_opts.certs.as_slice()[0].as_bytes() == b"a.pem"
                    && s.tls_opts.certs.as_slice()[1].as_bytes() == b"b.pem",
                "repeatable InlineVec values"
            );
            invariant!(
                s.net_opts.bind == Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443)),
                "flattened SocketAddr"
            );
            invariant!(
                s.net_opts.allow_cidr.is_some_and(|n| n.prefix_len() == 8),
                "flattened IpNet"
            );
            invariant!(s.net_opts.workers.get() == 4, "flattened NonZeroU16");
        }
        _ => invariant!(false, "expected RootCmd::Serve"),
    }

    // 3. Repeatable static capacity overflow -> explicit TooManyValues.
    let overflow = RootCli::parse_slice(&[
        b"carbyne-ctl",
        b"serve",
        b"--cert",
        b"1.pem",
        b"--cert",
        b"2.pem",
        b"--cert",
        b"3.pem",
        b"--cert",
        b"4.pem",
    ]);
    invariant!(
        overflow
            == Err(CliError::TooManyValues {
                name: "--cert",
                max: 3,
            }),
        "repeatable InlineVec TooManyValues"
    );

    // 4. Custom parser error carries expected label.
    let odd_port = RootCli::parse_slice(&[b"carbyne-ctl", b"serve", b"--port", b"8081"]);
    invariant!(
        odd_port
            == Err(CliError::InvalidValue {
                flag: "--port",
                value: b"8081",
                expected: "even u16",
            }),
        "custom parser InvalidValue"
    );

    // 5. Nested subcommands (2 levels deep) + nested `--help` path.
    let nested = RootCli::parse_slice(&[
        b"carbyne-ctl",
        b"db",
        b"--timeout",
        b"250ms",
        b"migrate",
        b"--dry-run",
        b"--target",
        b"1.5.0",
    ])
    .unwrap();
    match nested {
        ParseOutcome::Parsed(r) => match r.cmd {
            RootCmd::Db(db) => {
                invariant!(
                    db.timeout == Duration::from_millis_saturating(250),
                    "nested parent flag"
                );
                match db.action {
                    DbAction::Migrate(m) => {
                        invariant!(m.dry_run, "nested child flag");
                        invariant!(
                            m.target == Some(Version::parse("1.5.0").unwrap()),
                            "nested child SemVer"
                        );
                    }
                    DbAction::Check => invariant!(false, "expected Migrate"),
                }
            }
            _ => invariant!(false, "expected Db"),
        },
        _ => invariant!(false, "expected Parsed nested"),
    }

    // Nested subcommand `--help` renders full command path `carbyne-ctl db migrate`.
    let nested_help =
        RootCli::parse_slice(&[b"carbyne-ctl", b"db", b"migrate", b"--help"]).unwrap();
    let ParseOutcome::Help(hreq) = nested_help else {
        invariant!(false, "expected nested Help");
        return;
    };
    let mut hraw = [const { MaybeUninit::<u8>::uninit() }; 2048];
    let mut hbuf = ByteBuf::from_uninit_slice(&mut hraw);
    hreq.format(&mut hbuf).unwrap();
    let htxt = core::str::from_utf8(hbuf.as_bytes()).unwrap();
    invariant!(
        htxt.contains("Usage: carbyne-ctl db migrate [OPTIONS]")
            && htxt.contains("--dry-run")
            && htxt.contains("--target <VER>"),
        "nested subcommand help rendering"
    );

    // 6. Unit subcommand: parsed, `--help`, `--version`, and unknown flag rejection.
    invariant!(
        matches!(
            RootCli::parse_slice(&[b"carbyne-ctl", b"status"]),
            Ok(ParseOutcome::Parsed(RootCli {
                cmd: RootCmd::Status,
                ..
            }))
        ),
        "unit subcommand parsed"
    );
    invariant!(
        RootCli::parse_slice(&[b"carbyne-ctl", b"status", b"-V"])
            == Ok(ParseOutcome::Version("1.2.3")),
        "unit subcommand version"
    );
    invariant!(
        RootCli::parse_slice(&[b"carbyne-ctl", b"status", b"--bogus"])
            == Err(CliError::UnknownLongFlag(b"bogus")),
        "unit subcommand rejects unknown flag"
    );
    invariant!(
        matches!(
            RootCli::parse_slice(&[b"carbyne-ctl", b"diag"]),
            Ok(ParseOutcome::Parsed(RootCli {
                cmd: RootCmd::HiddenDiag,
                ..
            }))
        ),
        "hidden subcommand accepted"
    );

    // 7. Root `--version` / `-V`, `--help` / `-h`, hidden items omitted, missing/unknown subcommands.
    invariant!(
        RootCli::parse_slice(&[b"carbyne-ctl", b"-V"]) == Ok(ParseOutcome::Version("2.3.4")),
        "root -V version"
    );
    invariant!(
        RootCli::parse_slice(&[b"carbyne-ctl", b"--version=1"])
            == Err(CliError::UnexpectedValue {
                long: "version",
                value: b"1",
            }),
        "version rejects inline value"
    );
    invariant!(
        RootCli::parse_slice(&[b"carbyne-ctl"]) == Err(CliError::MissingSubcommand),
        "missing required subcommand"
    );
    invariant!(
        RootCli::parse_slice(&[b"carbyne-ctl", b"nope"])
            == Err(CliError::UnknownSubcommand(b"nope")),
        "unknown subcommand"
    );

    let ParseOutcome::Help(root_help) = RootCli::parse_slice(&[b"carbyne-ctl", b"-h"]).unwrap()
    else {
        invariant!(false, "expected root Help");
        return;
    };
    hbuf.clear();
    root_help.format(&mut hbuf).unwrap();
    let root_htxt = core::str::from_utf8(hbuf.as_bytes()).unwrap();
    invariant!(
        root_htxt.contains("Carbyne cluster control CLI")
            && !root_htxt.contains("Extra detailed paragraph")
            && root_htxt.contains("Usage: carbyne-ctl [OPTIONS] <COMMAND>")
            && root_htxt.contains("Commands:")
            && root_htxt.contains("serve")
            && !root_htxt.contains("diag")
            && root_htxt.contains("-V, --version"),
        "root help formatting & hidden omission"
    );

    // Serve help merges flattened TlsOpts + NetOpts and hides `debug_secret`.
    let ParseOutcome::Help(serve_help) =
        RootCli::parse_slice(&[b"carbyne-ctl", b"serve", b"--help"]).unwrap()
    else {
        invariant!(false, "expected serve Help");
        return;
    };
    hbuf.clear();
    serve_help.format(&mut hbuf).unwrap();
    let serve_htxt = core::str::from_utf8(hbuf.as_bytes()).unwrap();
    invariant!(
        serve_htxt.contains("--tls")
            && serve_htxt.contains("--cert <PEM>")
            && serve_htxt.contains("--bind <ADDR>")
            && serve_htxt.contains("-w, --workers <N>")
            && serve_htxt.contains("[default: 1]")
            && !serve_htxt.contains("debug-secret"),
        "flattened help merge + hidden flag omission"
    );

    // 8. Positionals, `--`, `-h` override for `--host`, negative numbers, and required checks.
    let copy_ok = CopyCli::parse_slice(&[
        b"cp",
        b"-h",
        b"node-1",
        b"-o",
        b"-42",
        b"-",
        b"--",
        b"--help",
        b"-x",
        b"--not-a-flag",
    ])
    .unwrap();
    let ParseOutcome::Parsed(cp) = copy_ok else {
        invariant!(false, "expected Parsed CopyCli");
        return;
    };
    invariant!(cp.host == "node-1", "-h bound to --host instead of help");
    invariant!(cp.offset == -42, "negative i64 option value");
    invariant!(cp.input.as_bytes() == b"-", "bare '-' positional");
    invariant!(
        cp.output.is_some_and(|p| p.as_bytes() == b"--help"),
        "positional after '--' bypasses --help"
    );
    invariant!(
        cp.extras.as_slice() == ["-x", "--not-a-flag"],
        "variadic trailing positionals after '--'"
    );

    // `--help` still triggers help even when `-h` is overridden by `--host`, and help omits `-h`.
    let ParseOutcome::Help(cp_help) = CopyCli::parse_slice(&[b"cp", b"--help"]).unwrap() else {
        invariant!(false, "expected CopyCli --help");
        return;
    };
    hbuf.clear();
    cp_help.format(&mut hbuf).unwrap();
    let cp_htxt = core::str::from_utf8(hbuf.as_bytes()).unwrap();
    invariant!(
        cp_htxt.contains("Usage: cp [OPTIONS] <INPUT> [OUTPUT] [EXTRA]...")
            && cp_htxt.contains("-h, --host <STR>")
            && cp_htxt.contains("      --help")
            && !cp_htxt.contains("-h, --help"),
        "help adapts when -h is taken by user flag"
    );

    // Missing required named option & missing required positional.
    invariant!(
        CopyCli::parse_slice(&[b"cp", b"in.bin"])
            == Err(CliError::MissingRequired { name: "--host" }),
        "missing required option"
    );
    invariant!(
        CopyCli::parse_slice(&[b"cp", b"-h", b"node-1"])
            == Err(CliError::MissingRequired { name: "INPUT" }),
        "missing required positional"
    );
    invariant!(
        CopyCli::parse_slice(&[b"cp", b"-h", b"n", b"a", b"b", b"c", b"d", b"e"])
            == Err(CliError::TooManyValues {
                name: "EXTRA",
                max: 2,
            }),
        "variadic positional TooManyValues"
    );

    // 9. Optional subcommand & full `FromCliValue` type coverage.
    let typed = TypedCli::parse_slice(&[
        b"typed",
        b"--u8-v",
        b"255",
        b"--u32-nz",
        b"7",
        b"--i16-v",
        b"-300",
        b"--b-v",
        b"yes",
        b"--raw",
        b"\xff\x00ok",
        b"--ip",
        b"::1",
        b"--seed",
        b"0xdeadbeef",
        b"--req",
        b"^1.2.0",
    ])
    .unwrap();
    let ParseOutcome::Parsed(tv) = typed else {
        invariant!(false, "expected Parsed TypedCli");
        return;
    };
    invariant!(
        tv.u8_v == Some(255)
            && tv.u32_nz.map(NonZeroU32::get) == Some(7)
            && tv.i16_v == Some(-300)
            && tv.b_v == Some(true)
            && tv.raw == Some(b"\xff\x00ok")
            && tv.ip.is_some()
            && tv.seed == Some(Seed::from_u64(0xdead_beef))
            && tv.req == Some(VersionReq::parse("^1.2.0").unwrap())
            && tv.cmd.is_none(),
        "optional subcommand + FromCliValue types"
    );

    // 10. `format_error` on new CliError variants.
    let mut eraw = [const { MaybeUninit::<u8>::uninit() }; 256];
    let mut ebuf = ByteBuf::from_uninit_slice(&mut eraw);
    format_error(CliError::MissingRequired { name: "--host" }, &mut ebuf).unwrap();
    invariant!(
        ebuf.as_bytes() == b"error: missing required argument '--host'\n",
        "format_error MissingRequired"
    );
    ebuf.clear();
    format_error(
        CliError::TooManyValues {
            name: "--cert",
            max: 3,
        },
        &mut ebuf,
    )
    .unwrap();
    invariant!(
        ebuf.as_bytes() == b"error: too many values for '--cert' (maximum 3)\n",
        "format_error TooManyValues"
    );
    ebuf.clear();
    format_error(CliError::UnknownSubcommand(b"bad"), &mut ebuf).unwrap();
    invariant!(
        ebuf.as_bytes() == b"error: unknown subcommand 'bad'\n",
        "format_error UnknownSubcommand"
    );
    ebuf.clear();
    format_error(CliError::MissingSubcommand, &mut ebuf).unwrap();
    invariant!(
        ebuf.as_bytes() == b"error: missing required subcommand\n",
        "format_error MissingSubcommand"
    );

    // Static SPEC inspection works directly without parsing.
    invariant!(
        RootCli::SPEC.name == "carbyne-ctl" && RootCli::SPEC.subcommand_required,
        "static CommandSpec reflection"
    );
}

fn main(args: ProcessArgs) -> i32 {
    test_semver();
    test_ansi_and_render(&args);
    test_layered_config(&args);
    test_declarative_cli();

    let _ = carbyne_sys::write_stdout_all(b"cli_suite ok\n");
    0
}
