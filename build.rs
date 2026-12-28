fn main() {
    let idx_etag = gzip_asset("src/assets/index.html", "index.html.gz");
    let upd_etag = gzip_asset("src/assets/update.html", "update.html.gz");
    let cit_etag = build_cities_gz("src/time.rs", "cities.json.gz");
    println!("cargo:rustc-env=INDEX_ETAG={idx_etag}");
    println!("cargo:rustc-env=UPDATE_ETAG={upd_etag}");
    println!("cargo:rustc-env=CITIES_ETAG={cit_etag}");
    let target = std::env::var("TARGET").unwrap_or_default();
    if target.starts_with("xtensa-") {
        linker_be_nice();
        check_xtensa_linker_available();
        // make sure linkall.x is the last linker script (otherwise might cause problems with flip-link)
        println!("cargo:rustc-link-arg=-Tlinkall.x");
    }
}

fn fnv1a_64_etag(data: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("\"{h:016x}\"")
}

fn build_cities_gz(src: &str, out_name: &str) -> String {
    println!("cargo:rerun-if-changed={src}");
    let text = std::fs::read_to_string(src).expect("read time.rs");
    let start = text.find("pub const CITIES:").expect("CITIES start");
    let slice = &text[start..];
    let body_start = slice.find("= &[").expect("CITIES slice") + 4;
    let body_end = slice[body_start..].find("];").expect("CITIES end") + body_start;
    let mut json = String::from("[");
    for raw_line in slice[body_start..body_end].lines() {
        let no_comment = raw_line.split("//").next().unwrap_or("").trim();
        let t = no_comment.trim_end_matches(',');
        if let Some(inner) = t.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
            let parts: Vec<&str> = inner.split(',').map(|s| s.trim()).collect();
            assert_eq!(parts.len(), 4, "malformed CITIES entry: {raw_line}");
            if json.len() > 1 {
                json.push(',');
            }
            let lat: f32 = parts[1].parse().expect("city lat");
            let lon: f32 = parts[2].parse().expect("city lon");
            json.push_str(&format!("[{},{:.4},{:.4},{}]", parts[0], lat, lon, parts[3]));
        }
    }
    json.push(']');
    assert!(json.len() > 20, "parsed empty CITIES json");
    gzip_bytes(json.as_bytes(), out_name)
}

fn gzip_asset(src: &str, out_name: &str) -> String {
    println!("cargo:rerun-if-changed={src}");
    let raw = std::fs::read_to_string(src).expect("read web asset");
    let mut mini = String::with_capacity(raw.len());
    let mut in_raw = false;
    let mut in_script = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty()
            || (!in_raw && t.starts_with("<!--") && t.ends_with("-->"))
            || (in_script && t.starts_with("//"))
        {
            continue;
        }
        if t.contains("<script") {
            in_raw = true;
            in_script = true;
        } else if t.contains("<pre") || t.contains("<textarea") {
            in_raw = true;
        }
        if in_raw {
            mini.push_str(t);
        } else {
            let mut prev_space = false;
            for ch in t.chars() {
                if ch == ' ' || ch == '\t' {
                    if !prev_space {
                        mini.push(' ');
                        prev_space = true;
                    }
                } else {
                    mini.push(ch);
                    prev_space = false;
                }
            }
        }
        if t.contains("</script>") {
            in_raw = false;
            in_script = false;
        } else if t.contains("</pre>") || t.contains("</textarea>") {
            in_raw = false;
        }
        mini.push('\n');
    }
    gzip_bytes(mini.as_bytes(), out_name)
}

fn gzip_bytes(data: &[u8], out_name: &str) -> String {
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");
    let dst = std::path::Path::new(&out_dir).join(out_name);
    let mut child = std::process::Command::new("gzip")
        .args(["-9", "-n", "-c"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn gzip");
    let mut stdin = child.stdin.take().expect("stdin");
    let payload = data.to_vec();
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        stdin.write_all(&payload).expect("write gzip stdin");
    });
    let out = child.wait_with_output().expect("wait gzip");
    writer.join().expect("join gzip writer");
    assert!(out.status.success(), "gzip failed for {out_name}");
    let etag = fnv1a_64_etag(&out.stdout);
    std::fs::write(dst, out.stdout).expect("write gzipped asset");
    etag
}

#[cfg(unix)]
fn check_xtensa_linker_available() {
    println!("cargo:rerun-if-env-changed=PATH");

    let target = std::env::var("TARGET").unwrap_or_default();
    println!(
        "cargo:rerun-if-env-changed={}",
        cargo_linker_env_var(&target)
    );

    let linker = xtensa_linker(&target);

    let error = match std::process::Command::new(&linker)
        .arg("--version")
        .output()
    {
        Ok(_) => return,
        Err(error) => error,
    };

    let export_file = std::env::var("HOME")
        .map(|home| format!("{home}/export-esp.sh"))
        .unwrap_or_else(|_| "$HOME/export-esp.sh".to_string());

    panic!(
        "Xtensa linker `{linker}` was not found in PATH or could not be executed: {error}.\n\n\
         Xtensa targets on Unix require espup's environment export file to be sourced before building.\n\
         Try: `source {export_file}`\n\n\
         If the export file does not exist, run `espup install` first.\n\
         For more details, see:\n\
         https://github.com/esp-rs/espup?tab=readme-ov-file#environment-variables-setup"
    );
}

#[cfg(not(unix))]
fn check_xtensa_linker_available() {}

#[cfg(unix)]
fn xtensa_linker(target: &str) -> String {
    if let Some(linker) = cargo_configured_linker(target) {
        return linker;
    }

    target
        .strip_prefix("xtensa-")
        .and_then(|target| target.strip_suffix("-none-elf"))
        .map(|chip| format!("xtensa-{chip}-elf-gcc"))
        .unwrap_or_else(|| "xtensa-esp32-elf-gcc".to_string())
}

#[cfg(unix)]
fn cargo_configured_linker(target: &str) -> Option<String> {
    std::env::var(cargo_linker_env_var(target)).ok()
}

#[cfg(unix)]
fn cargo_linker_env_var(target: &str) -> String {
    let target = target.replace('-', "_").to_ascii_uppercase();
    format!("CARGO_TARGET_{target}_LINKER")
}

fn linker_be_nice() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 2 {
        let kind = &args[1];
        let what = &args[2];

        match kind.as_str() {
            "undefined-symbol" => match what.as_str() {
                what if what.starts_with("_defmt_") => {
                    eprintln!();
                    eprintln!(
                        "💡 `defmt` not found - make sure `defmt.x` is added as a linker script and you have included `use defmt_rtt as _;`"
                    );
                    eprintln!();
                }
                "_stack_start" => {
                    eprintln!();
                    eprintln!("💡 Is the linker script `linkall.x` missing?");
                    eprintln!();
                }
                what if what.starts_with("esp_rtos_") => {
                    eprintln!();
                    eprintln!(
                        "💡 `esp-radio` has no scheduler enabled. Make sure you have initialized `esp-rtos` or provided an external scheduler."
                    );
                    eprintln!();
                }
                "embedded_test_linker_file_not_added_to_rustflags" => {
                    eprintln!();
                    eprintln!(
                        "💡 `embedded-test` not found - make sure `embedded-test.x` is added as a linker script for tests"
                    );
                    eprintln!();
                }
                "free"
                | "malloc"
                | "calloc"
                | "get_free_internal_heap_size"
                | "malloc_internal"
                | "realloc_internal"
                | "calloc_internal"
                | "free_internal" => {
                    eprintln!();
                    eprintln!(
                        "💡 Did you forget the `esp-alloc` dependency or didn't enable the `compat` feature on it?"
                    );
                    eprintln!();
                }
                _ => (),
            },
            // we don't have anything helpful for "missing-lib" yet
            _ => {
                std::process::exit(1);
            }
        }

        std::process::exit(0);
    }

    println!(
        "cargo:rustc-link-arg=-Wl,--error-handling-script={}",
        std::env::current_exe().unwrap().display()
    );
}
