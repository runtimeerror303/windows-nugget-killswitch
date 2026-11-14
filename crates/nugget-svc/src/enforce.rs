//! Исполнитель для Windows: WFP-блокировки, разрыв TCP, адаптеры, завершение программ.

use std::os::windows::process::CommandExt;
use std::process::Command;

use nugget_core::config::{Config, ProgramRule};
use nugget_wfp::engine::{Engine, SetFlags, luid_of_index};
use nugget_wfp::plan::{self, Context, FilterSet};

use crate::core::{EnforceReport, Enforcer};
use crate::procs;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const PERSISTENT: SetFlags = SetFlags {
    persistent: true,
    boot_time: false,
};

pub struct WinEnforcer {
    self_exe: String,
}

impl WinEnforcer {
    pub fn new() -> Self {
        WinEnforcer {
            self_exe: std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        }
    }

    fn context(&self, cfg: &Config) -> Context {
        let radmin_luid = if cfg.block.allow_radmin {
            nugget_net::route::find_adapter(&cfg.block.radmin_adapter_match)
                .ok()
                .flatten()
                .and_then(|a| luid_of_index(a.if_index))
        } else {
            None
        };
        Context {
            self_exe: self.self_exe.clone(),
            radmin_luid,
        }
    }

    fn replace(
        &self,
        set: FilterSet,
        specs: &[plan::FilterSpec],
        flags: SetFlags,
        r: &mut EnforceReport,
    ) {
        match Engine::open(false).and_then(|e| {
            let rep = e.replace(set, specs, flags)?;
            Ok((rep, e.has_set(set) || specs.is_empty()))
        }) {
            Ok((rep, present)) => {
                r.notes.push(format!(
                    "WFP «{}»: установлено фильтров {}",
                    set.name(),
                    rep.added
                ));
                for s in rep.skipped {
                    r.notes
                        .push(format!("WFP «{}»: пропущено — {s}", set.name()));
                }
                if !present {
                    r.fail(format!(
                        "WFP «{}»: фильтры не обнаружены после установки",
                        set.name()
                    ));
                }
            }
            Err(e) => r.fail(format!("WFP «{}» не установлен: {e}", set.name())),
        }
    }

    fn remove(&self, set: FilterSet, r: &mut EnforceReport) {
        // Чтение доступно без прав администратора: не трогаем то, чего нет.
        if Engine::open(false).is_ok_and(|e| !e.has_set(set)) {
            return;
        }
        match Engine::open(false).and_then(|e| e.remove(set)) {
            Ok(0) => {}
            Ok(n) => r
                .notes
                .push(format!("WFP «{}»: снято фильтров {n}", set.name())),
            Err(e) => r.fail(format!("WFP «{}» не снят: {e}", set.name())),
        }
    }
}

/// `netsh interface set interface name="…" admin=enabled|disabled`.
fn set_adapter(name: &str, enabled: bool) -> Result<(), String> {
    let out = Command::new("netsh")
        .args(["interface", "set", "interface"])
        .raw_arg(format!("name=\"{}\"", name.replace('"', "")))
        .arg(if enabled {
            "admin=enabled"
        } else {
            "admin=disabled"
        })
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("netsh завершился с кодом {:?}", out.status.code()))
    }
}

impl Enforcer for WinEnforcer {
    fn apply_block(&mut self, cfg: &Config) -> EnforceReport {
        let mut r = EnforceReport::ok();
        let specs = plan::network_block(cfg, &self.context(cfg), true);
        self.replace(FilterSet::Full, &specs, PERSISTENT, &mut r);

        // Уже установленные соединения: разрываем IPv4 TCP (кроме службы и VPN-клиента).
        let procs = procs::list();
        let mut allowed = procs::pids_of(&procs, &cfg.block.vpn_client_paths);
        allowed.insert(std::process::id());
        let tcp = procs::reset_tcp(cfg, &allowed);
        r.notes.push(format!(
            "Разорвано TCP-соединений IPv4: {} (не удалось: {})",
            tcp.closed, tcp.failed
        ));
        if tcp.failed > 0 {
            r.fail("Часть установленных соединений не разорвана".into());
        }

        for name in &cfg.block.disable_adapters {
            match set_adapter(name, false) {
                Ok(()) => r.notes.push(format!("Адаптер «{name}» отключён")),
                Err(e) => r.fail(format!("Адаптер «{name}» не отключён: {e}")),
            }
        }
        r
    }

    fn remove_block(&mut self, cfg: &Config) -> EnforceReport {
        let mut r = EnforceReport::ok();
        self.remove(FilterSet::Full, &mut r);
        for name in &cfg.block.disable_adapters {
            match set_adapter(name, true) {
                Ok(()) => r.notes.push(format!("Адаптер «{name}» включён")),
                Err(e) => r.fail(format!("Адаптер «{name}» не включён: {e}")),
            }
        }
        r
    }

    fn apply_strict(&mut self, cfg: &Config) -> EnforceReport {
        let mut r = EnforceReport::ok();
        let specs = plan::network_block(cfg, &self.context(cfg), true);
        self.replace(FilterSet::Strict, &specs, PERSISTENT, &mut r);
        r
    }

    fn remove_strict(&mut self) -> EnforceReport {
        let mut r = EnforceReport::ok();
        self.remove(FilterSet::Strict, &mut r);
        r
    }

    fn cut_programs(&mut self, paths: &[String]) -> EnforceReport {
        let mut r = EnforceReport::ok();
        self.replace(
            FilterSet::Programs,
            &plan::program_block(paths),
            PERSISTENT,
            &mut r,
        );
        r
    }

    fn restore_programs(&mut self) -> EnforceReport {
        let mut r = EnforceReport::ok();
        self.remove(FilterSet::Programs, &mut r);
        r
    }

    fn terminate_programs(&mut self, rules: &[ProgramRule]) -> EnforceReport {
        let mut r = EnforceReport::ok();
        let procs = procs::list();
        for rule in rules {
            let found = procs::matching(&procs, &rule.path, rule.include_children);
            if found.is_empty() {
                continue;
            }
            if !rule.allow_force {
                r.fail(format!(
                    "{}: не закрылась ({} процессов), принудительное завершение запрещено",
                    rule.path,
                    found.len()
                ));
                continue;
            }
            for p in found {
                match procs::terminate(p.pid) {
                    Ok(()) => r.notes.push(format!(
                        "{}: PID {} завершён принудительно",
                        rule.path, p.pid
                    )),
                    Err(e) => r.fail(format!("{}: PID {} не завершён: {e}", rule.path, p.pid)),
                }
            }
        }
        r
    }

    fn sync_boot(&mut self, enabled: bool) -> EnforceReport {
        let mut r = EnforceReport::ok();
        if enabled {
            let flags = SetFlags {
                persistent: false,
                boot_time: true,
            };
            self.replace(FilterSet::Boot, &plan::boot_block(), flags, &mut r);
        } else {
            self.remove(FilterSet::Boot, &mut r);
        }
        r
    }

    fn cleanup(
        &mut self,
        keep_full: bool,
        keep_strict: bool,
        keep_programs: bool,
    ) -> EnforceReport {
        let mut r = EnforceReport::ok();
        if !keep_full {
            self.remove(FilterSet::Full, &mut r);
        }
        if !keep_strict {
            self.remove(FilterSet::Strict, &mut r);
        }
        if !keep_programs {
            self.remove(FilterSet::Programs, &mut r);
        }
        r
    }
}

/// Снимает все фильтры утилиты и включает адаптеры из конфига (аварийная разблокировка, удаление).
pub fn remove_everything(cfg: Option<&Config>) -> Result<Vec<String>, String> {
    let mut notes = Vec::new();
    let e = Engine::open(false).map_err(|e| e.to_string())?;
    let n = e.remove_everything().map_err(|e| e.to_string())?;
    notes.push(format!("Снято фильтров WFP: {n}"));
    if let Some(cfg) = cfg {
        for name in &cfg.block.disable_adapters {
            match set_adapter(name, true) {
                Ok(()) => notes.push(format!("Адаптер «{name}» включён")),
                Err(e) => notes.push(format!("Адаптер «{name}» не включён: {e}")),
            }
        }
    }
    Ok(notes)
}

/// Проверка блокировки: фильтры строгого режима в динамической сессии на `secs` секунд.
/// При выходе процесса (в том числе аварийном) WFP удаляет их сам.
pub fn self_test(cfg: &Config, secs: u64) -> Result<(), String> {
    let e = Engine::open(true).map_err(|e| e.to_string())?;
    let me = WinEnforcer::new();
    let specs = plan::network_block(cfg, &me.context(cfg), true);
    let rep = e
        .replace(FilterSet::Strict, &specs, SetFlags::default())
        .map_err(|e| e.to_string())?;
    println!("Блокировка включена на {secs} с (фильтров: {}).", rep.added);
    for s in rep.skipped {
        println!("  пропущено: {s}");
    }
    println!("Проверьте: сайты в браузере не открываются, Amnezia подключается.");
    std::thread::sleep(std::time::Duration::from_secs(secs));
    drop(e);
    println!("Блокировка снята.");
    Ok(())
}
