//! Who is using a loaded wallet. `unloadwallet` refuses new work and waits for
//! what is running, so nothing touches the wallet's files once it returned:
//! loaded again, a second copy of its store would not see what the first one
//! holds or hands out.

use tokio::sync::watch;

#[derive(Default)]
struct Use {
    closed: bool,
    running: usize,
}

pub struct InUse(watch::Sender<Use>);

impl Default for InUse {
    fn default() -> Self {
        Self(watch::Sender::new(Use::default()))
    }
}

/// Work on a wallet that an unload waits for, until dropped.
pub struct Guard(watch::Sender<Use>);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.send_modify(|u| u.running -= 1);
    }
}

impl InUse {
    /// Start work; `None` once the wallet is being unloaded. Never waits.
    pub fn enter(&self) -> Option<Guard> {
        self.0
            .send_if_modified(|u| {
                u.running += usize::from(!u.closed);
                !u.closed
            })
            .then(|| Guard(self.0.clone()))
    }

    pub fn is_closed(&self) -> bool {
        self.0.borrow().closed
    }

    /// Refuse new work from now on.
    pub fn close(&self) {
        self.0.send_modify(|u| u.closed = true);
    }

    /// Returns once the wallet is being unloaded.
    pub async fn closed(&self) {
        // The sender is `self`: never gone.
        let _ = self.0.subscribe().wait_for(|u| u.closed).await;
    }

    /// Returns once nothing is running.
    pub async fn idle(&self) {
        let _ = self.0.subscribe().wait_for(|u| u.running == 0).await;
    }
}
