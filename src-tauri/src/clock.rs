use std::{
    ops::Add,
    time::{Duration, Instant, SystemTime},
};

/// Now, by the computer's clock and by one that can't be set. The first can be put back, and the second may
/// stand still while the computer sleeps.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Moment {
    pub wall: SystemTime,
    pub steady: Instant,
}

impl Moment {
    pub fn now() -> Self {
        Moment { wall: SystemTime::now(), steady: Instant::now() }
    }

    /// The longer one of what the two clocks say
    pub fn since(self, earlier: Moment) -> Duration {
        let wall = self.wall.duration_since(earlier.wall).unwrap_or_default();
        wall.max(self.steady.saturating_duration_since(earlier.steady))
    }
}

impl Add<Duration> for Moment {
    type Output = Moment;
    fn add(self, d: Duration) -> Moment {
        Moment { wall: self.wall + d, steady: self.steady + d }
    }
}
