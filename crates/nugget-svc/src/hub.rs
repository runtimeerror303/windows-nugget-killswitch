//! Общий статус службы для подключённых треев (длинный опрос).

use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

use nugget_ipc::Status;

pub struct StatusHub {
    inner: Mutex<Status>,
    changed: Condvar,
}

impl StatusHub {
    pub fn new(initial: Status) -> Self {
        StatusHub {
            inner: Mutex::new(initial),
            changed: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Status> {
        // Паника в другом потоке не должна останавливать раздачу статуса.
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn snapshot(&self) -> Status {
        self.lock().clone()
    }

    /// Публикует статус. Номер растёт и ожидающие просыпаются только при реальном изменении.
    pub fn update(&self, mut next: Status) {
        let mut cur = self.lock();
        next.seq = cur.seq;
        if *cur != next {
            next.seq = cur.seq + 1;
            *cur = next;
            self.changed.notify_all();
        }
    }

    /// Ждёт статус с номером больше `after_seq` не дольше `timeout`.
    pub fn wait_after(&self, after_seq: u64, timeout: Duration) -> Status {
        let guard = self.lock();
        let (guard, _) = self
            .changed
            .wait_timeout_while(guard, timeout, |s| s.seq <= after_seq)
            .unwrap_or_else(|p| p.into_inner());
        guard.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nugget_core::machine::{Phase, TunnelState};
    use std::sync::Arc;
    use std::time::Instant;

    fn status() -> Status {
        Status {
            seq: 0,
            service_version: "t".into(),
            phase: Phase::Unconfigured,
            tunnel: TunnelState::Unknown,
            observe_only: true,
            strict_mode: false,
            last_v4: None,
            last_v6: None,
            last_check_unix_ms: None,
            trigger: None,
            config_error: None,
            data_dir: Default::default(),
            notices: vec![],
            close_request: None,
        }
    }

    #[test]
    fn seq_changes_only_on_real_change() {
        let hub = StatusHub::new(status());
        hub.update(status());
        assert_eq!(hub.snapshot().seq, 0);
        let mut s = status();
        s.phase = Phase::Disarmed;
        hub.update(s.clone());
        assert_eq!(hub.snapshot().seq, 1);
        hub.update(s);
        assert_eq!(hub.snapshot().seq, 1);
    }

    #[test]
    fn wait_wakes_on_update_and_times_out() {
        let hub = Arc::new(StatusHub::new(status()));
        let t = Instant::now();
        assert_eq!(hub.wait_after(0, Duration::from_millis(50)).seq, 0);
        assert!(t.elapsed() >= Duration::from_millis(50));

        let h2 = hub.clone();
        let waiter = std::thread::spawn(move || h2.wait_after(0, Duration::from_secs(10)).seq);
        std::thread::sleep(Duration::from_millis(50));
        let mut s = status();
        s.strict_mode = true;
        hub.update(s);
        assert_eq!(waiter.join().unwrap(), 1);
    }
}
