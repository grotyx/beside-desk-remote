//! Authorization-local policy. Unknown inventory never counts as an empty observation.
use std::time::{Duration, Instant};

pub(super) const EMPTY_FOR: Duration = Duration::from_secs(2);
pub(super) const READY_WITHIN: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) enum Headless {
    #[default]
    Watching,
    EmptySince(Instant),
    Creating(Instant),
    Ready,
    Failed,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Action {
    Wait,
    Create,
    Publish,
    Release,
}

impl Headless {
    /// `empty` is true only for a reliable empty inventory with capture authorized.
    pub(super) fn observe(&mut self, now: Instant, empty: bool, shareable: bool) -> Action {
        use Action::*;
        match *self {
            Self::Watching | Self::EmptySince(_) if !empty => *self = Self::Watching,
            Self::Watching => *self = Self::EmptySince(now),
            Self::EmptySince(since) if now.duration_since(since) >= EMPTY_FOR => {
                *self = Self::Creating(now + READY_WITHIN);
                return Create;
            }
            Self::Creating(deadline) if !empty || now >= deadline => {
                *self = Self::Failed;
                return Release;
            }
            Self::Creating(_) if shareable => {
                *self = Self::Ready;
                return Publish;
            }
            _ => {}
        }
        Wait
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        match *self {
            Self::Creating(deadline) => Some(deadline),
            _ => None,
        }
    }
}

#[derive(Default)]
pub(super) enum Visibility {
    #[default]
    Real,
    Creating,
    Pending(u32),
    Visible(u32),
    Ended,
}

impl Visibility {
    pub(super) fn filter(&self, ids: &mut Vec<u32>) -> Option<u32> {
        match *self {
            Self::Real => {}
            Self::Creating | Self::Ended => ids.clear(),
            Self::Pending(id) => ids.retain(|&other| other != id),
            Self::Visible(id) => {
                if let Some(index) = ids.iter().position(|&other| other == id) {
                    ids[..=index].rotate_right(1);
                    return Some(id);
                }
            }
        }
        None
    }

    pub(super) fn set(&mut self, next: Self) -> bool {
        if matches!(self, Self::Ended) {
            return false;
        }
        *self = next;
        true
    }
}

#[derive(Default)]
pub(super) struct Layout {
    pub(super) visibility: Visibility,
    track_input: bool,
    confirmed: Option<(u64, Vec<u32>)>,
}

impl Layout {
    pub(super) fn set(&mut self, next: Visibility) -> bool {
        if !self.visibility.set(next) {
            return false;
        }
        self.track_input |= matches!(self.visibility, Visibility::Visible(_));
        self.confirmed = None;
        true
    }

    pub(super) fn permits_input(&mut self, online: &[u32], generation: u64, fresh: bool) -> bool {
        let available = match self.visibility {
            Visibility::Real => !online.is_empty(),
            Visibility::Visible(id) => online.contains(&id),
            _ => false,
        };
        if !available {
            self.confirmed = None;
            return false;
        }
        if !self.track_input {
            return true;
        }
        if fresh {
            self.confirmed = Some((generation, online.to_vec()));
        }
        let matches = self
            .confirmed
            .as_ref()
            .is_some_and(|(observed, ids)| *observed == generation && ids == online);
        if !matches {
            self.confirmed = None;
        }
        matches
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_observations_must_be_separated_and_uninterrupted() {
        let t = Instant::now();
        let mut s = Headless::default();
        assert_eq!(s.observe(t, false, false), Action::Wait);
        assert_eq!(s.observe(t, true, false), Action::Wait);
        assert_eq!(s.observe(t + EMPTY_FOR, false, false), Action::Wait);
        assert_eq!(s.observe(t + EMPTY_FOR, true, false), Action::Wait);
        assert_eq!(s.observe(t + EMPTY_FOR * 2, true, false), Action::Create);
    }

    #[test]
    fn failed_or_late_creation_stays_failed_until_new_view() {
        let t = Instant::now();
        for (elapsed, empty) in [(READY_WITHIN, true), (Duration::ZERO, false)] {
            let mut s = Headless::default();
            s.observe(t, true, false);
            s.observe(t + EMPTY_FOR, true, false);
            let now = t + EMPTY_FOR + elapsed;
            assert_eq!(s.observe(now, empty, true), Action::Release);
            assert_eq!(s.observe(now + EMPTY_FOR, true, true), Action::Wait);
        }
    }

    #[test]
    fn publishing_requires_ready_display_and_does_not_end_on_hotplug() {
        let t = Instant::now();
        let mut s = Headless::default();
        s.observe(t, true, false);
        let now = t + EMPTY_FOR;
        assert_eq!(s.observe(now, true, false), Action::Create);
        assert_eq!(s.deadline(), Some(now + READY_WITHIN));
        assert_eq!(s.observe(now, true, false), Action::Wait);
        assert_eq!(s.observe(now, true, true), Action::Publish);
        assert_eq!(s.observe(now, false, true), Action::Wait);
    }

    #[test]
    fn pending_display_is_hidden_and_cancellation_rejects_late_publication() {
        let mut layout = Layout::default();
        assert!(layout.set(Visibility::Creating));
        assert!(layout.set(Visibility::Pending(42)));
        let mut ids = vec![3, 42];
        assert_eq!(layout.visibility.filter(&mut ids), None);
        assert_eq!(ids, [3]);
        assert!(!layout.permits_input(&[42], 0, false));
        assert!(layout.set(Visibility::Ended));
        assert!(!layout.set(Visibility::Visible(42)));
        assert_eq!(layout.visibility.filter(&mut ids), None);
        assert!(ids.is_empty());
    }

    #[test]
    fn input_requires_a_fresh_grant_for_each_online_layout() {
        let mut layout = Layout::default();
        assert!(layout.set(Visibility::Visible(42)));
        assert!(layout.permits_input(&[42], 0, true));

        let mut ids = vec![3, 42, 7];
        assert_eq!(layout.visibility.filter(&mut ids), Some(42));
        assert_eq!(ids, [42, 3, 7]);
        assert!(!layout.permits_input(&ids, 1, false));
        assert!(layout.permits_input(&ids, 1, true));
        assert!(layout.permits_input(&ids, 1, false));
        assert!(!layout.permits_input(&[42, 3], 2, false));
        assert!(!layout.permits_input(&ids, 3, false));
        assert!(layout.permits_input(&ids, 3, true));

        // A topology event invalidates a grant even if the inventory returns to the same list.
        assert!(!layout.permits_input(&ids, 5, false));
        assert!(layout.permits_input(&ids, 5, true));
        assert!(layout.set(Visibility::Real));
        assert!(!layout.permits_input(&[3], 6, false));
        assert!(layout.permits_input(&[3], 6, true));
    }
}
