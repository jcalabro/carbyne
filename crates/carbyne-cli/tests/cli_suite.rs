#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![allow(clippy::cast_possible_truncation)]

use core::mem::MaybeUninit;

use carbyne_alloc::{Align, MemoryMap};
use carbyne_bytes::ByteBuf;
use carbyne_cli::{
    Align as ColAlign, AnsiColor, AnsiWriter, BorderStyle, ColorMode, ConfigSource, FlagSpec,
    LayeredConfig, SemVerError, Style, Version, VersionReq, format_progress_bar, format_sparkline,
    render_table, strip_ansi, visible_display_width,
};
use carbyne_encoding::yaml::YamlLimits;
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
        cfg.get_ip("server.host")
            == Some(carbyne_net::IpAddr::V4(carbyne_net::Ipv4Addr::LOCALHOST)),
        "LayeredConfig::get_ip"
    );

    invariant!(
        cfg.get_socket_addr("server.addr")
            == Some(carbyne_net::SocketAddr::new(
                carbyne_net::IpAddr::V4(carbyne_net::Ipv4Addr::LOCALHOST),
                8080
            )),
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

fn main(args: ProcessArgs) -> i32 {
    test_semver();
    test_ansi_and_render(&args);
    test_layered_config(&args);

    let _ = carbyne_sys::write_stdout_all(b"cli_suite ok\n");
    0
}
