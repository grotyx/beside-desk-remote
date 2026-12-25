//! Temporary input source selection for one remote keyboard control interval.

pub(crate) trait Sources {
    type Source: PartialEq;

    fn current(&mut self) -> Result<Self::Source, String>;
    fn latin(&self, current: &Self::Source) -> Result<Self::Source, String>;
    fn select(&self, source: &Self::Source) -> Result<(), String>;
}

pub(crate) struct Override<B: Sources> {
    pub backend: B,
    attempted: bool,
    change: Option<(B::Source, B::Source)>,
    restore_attempts: u8,
}

impl<B: Sources> Override<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            attempted: false,
            change: None,
            restore_attempts: 0,
        }
    }

    pub fn begin(&mut self) -> Result<(), String> {
        if std::mem::replace(&mut self.attempted, true) || self.change.is_some() {
            return Ok(());
        }
        let previous = self.backend.current()?;
        let latin = self.backend.latin(&previous)?;
        if previous != latin {
            // Keep the pair even if the OS times out after applying the switch.
            self.change = Some((previous, latin));
            self.restore_attempts = 0;
            let (_, latin) = self.change.as_ref().expect("source pair was saved");
            self.backend.select(latin)?;
        }
        Ok(())
    }

    pub fn end(&mut self) -> Result<(), String> {
        self.attempted = false;
        let Some((previous, latin)) = &self.change else {
            return Ok(());
        };
        let result = self.backend.current().and_then(|current| {
            if current == *latin {
                self.backend.select(previous)
            } else {
                Ok(())
            }
        });
        self.restore_attempts += 1;
        if result.is_ok() || self.restore_attempts >= 3 {
            self.change = None;
        }
        result
    }

    #[cfg(target_os = "macos")]
    pub fn needs_restore(&self) -> bool {
        self.change.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Fake {
        current: RefCell<&'static str>,
        writes: RefCell<Vec<&'static str>>,
        fail_after_switch: bool,
        fail_read: bool,
    }

    impl Sources for Fake {
        type Source = &'static str;

        fn current(&mut self) -> Result<Self::Source, String> {
            if std::mem::take(&mut self.fail_read) {
                return Err("source query failed".into());
            }
            Ok(*self.current.borrow())
        }

        fn latin(&self, _: &Self::Source) -> Result<Self::Source, String> {
            Ok("Latin")
        }

        fn select(&self, source: &Self::Source) -> Result<(), String> {
            self.current.replace(source);
            self.writes.borrow_mut().push(source);
            if self.fail_after_switch && *source == "Latin" {
                return Err("timed out".into());
            }
            Ok(())
        }
    }

    fn ime(fail_after_switch: bool) -> Override<Fake> {
        Override::new(Fake {
            current: RefCell::new("Hangul"),
            writes: RefCell::default(),
            fail_after_switch,
            fail_read: false,
        })
    }

    #[test]
    fn selects_once_per_control_interval_and_restores_even_after_a_late_reply() {
        for failed in [false, true] {
            let mut guard = ime(failed);
            for _ in 0..2 {
                assert_eq!(guard.begin().is_err(), failed);
                guard.begin().unwrap();
                guard.end().unwrap();
                guard.end().unwrap();
            }
            assert_eq!(
                *guard.backend.writes.borrow(),
                ["Latin", "Hangul", "Latin", "Hangul"]
            );
        }
    }

    #[test]
    fn retries_a_failed_restore_and_rechecks_the_source() {
        for local_change in [false, true] {
            let mut guard = ime(false);
            guard.begin().unwrap();
            guard.backend.fail_read = true;
            assert!(guard.end().is_err());
            if local_change {
                guard.backend.current.replace("Japanese");
            }
            guard.end().unwrap();
            let expected = if local_change { "Japanese" } else { "Hangul" };
            assert_eq!(*guard.backend.current.borrow(), expected);
        }
    }

    #[test]
    fn leaves_a_local_source_change_alone() {
        let mut guard = ime(false);
        guard.begin().unwrap();
        guard.backend.current.replace("Japanese");
        guard.begin().unwrap();
        guard.end().unwrap();
        assert_eq!(*guard.backend.current.borrow(), "Japanese");
        assert_eq!(*guard.backend.writes.borrow(), ["Latin"]);
    }
}
