//! Окно Windows Nugget Killswitch (Slint, Material 3 Expressive).
//!
//! ```text
//! nugget-gui [--pipe NAME] [--page N]      окно без повышенных прав
//! nugget-gui --elevated [--action A] …     то же окно после перезапуска через UAC
//! ```
//!
//! `--pipe` — отладочный канал (`nugget-svc console --pipe …`); с ним окно не требует,
//! чтобы сервер канала был службой в сессии 0.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod app;
#[cfg(all(windows, debug_assertions))]
mod png;
#[cfg(all(windows, debug_assertions))]
mod snapshot;
mod view;
#[cfg(windows)]
mod win;

#[cfg(windows)]
slint::include_modules!();

#[derive(Debug, Default, PartialEq)]
struct Args {
    pipe: Option<String>,
    elevated: bool,
    page: i32,
    action: Option<String>,
    pos: Option<(i32, i32)>,
    size: Option<(u32, u32)>,
}

fn pair<T: std::str::FromStr>(s: &str) -> Option<(T, T)> {
    let (a, b) = s.split_once(',')?;
    Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut out = Args::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("после {a} нужно значение"))
        };
        match a.as_str() {
            "--pipe" => out.pipe = Some(value()?),
            "--elevated" => out.elevated = true,
            "--page" => out.page = value()?.parse().map_err(|_| "некорректная страница")?,
            "--action" => out.action = Some(value()?),
            "--pos" => out.pos = pair(&value()?),
            "--size" => out.size = pair(&value()?),
            other => return Err(format!("неизвестный параметр: {other}")),
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let endpoint = match args.pipe {
        Some(p) => nugget_ipc::client::Endpoint { pipe: p, dev: true },
        None => nugget_ipc::client::Endpoint {
            pipe: nugget_ipc::DEFAULT_PIPE_NAME.to_owned(),
            dev: false,
        },
    };
    let name = if endpoint.dev {
        format!("{}-dev", app::INSTANCE_NAME)
    } else {
        app::INSTANCE_NAME.to_owned()
    };
    // После перезапуска через UAC прежнее окно ещё закрывается — подождём его.
    let Some(instance) = win::Instance::acquire(&name, if args.elevated { 8000 } else { 0 }) else {
        win::Instance::signal_existing(&name);
        return;
    };
    let opts = app::Options {
        endpoint,
        page: args.page,
        action: args.action,
        pos: args.pos,
        size: args.size,
    };
    if let Err(e) = app::run(opts, instance) {
        eprintln!("не удалось открыть окно: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("nugget-gui работает только в Windows");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parses_relaunch_arguments() {
        let a = parse_args(&args(
            "--elevated --page 1 --pos -8,20 --size 980,720 --action pause:15 --pipe x",
        ))
        .unwrap();
        assert_eq!(
            a,
            Args {
                pipe: Some("x".into()),
                elevated: true,
                page: 1,
                action: Some("pause:15".into()),
                pos: Some((-8, 20)),
                size: Some((980, 720)),
            }
        );
        assert!(parse_args(&args("--bogus")).is_err());
        assert!(parse_args(&args("--page")).is_err());
    }
}
