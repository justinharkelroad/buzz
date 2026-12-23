//! Observe process exits independently of open UI panels; preserve explicit Stop intent.
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager};

use super::restart_budget::RestartBudget;
use super::ManagedAgentRuntimeKey;

type Scope = (String, ManagedAgentRuntimeKey);
static BUDGETS: OnceLock<Mutex<HashMap<Scope, RestartBudget>>> = OnceLock::new();
static MONITOR_STARTED: AtomicBool = AtomicBool::new(false);

fn budgets() -> &'static Mutex<HashMap<Scope, RestartBudget>> {
    BUDGETS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn unexpected_exit(instance: &str, key: &ManagedAgentRuntimeKey) {
    if let Ok(mut registry) = budgets().lock() {
        registry
            .entry((instance.to_owned(), key.clone()))
            .or_default()
            .unexpected_exit(Instant::now());
    }
}

pub(super) fn cancel(instance: &str, key: &ManagedAgentRuntimeKey) {
    if let Ok(mut registry) = budgets().lock() {
        registry.remove(&(instance.to_owned(), key.clone()));
    }
}

pub(super) fn cancel_agent(instance: &str, pubkey: &str) {
    if let Ok(mut registry) = budgets().lock() {
        registry.retain(|(owner, key), _| {
            owner != instance || !key.pubkey.eq_ignore_ascii_case(pubkey)
        });
    }
}

pub(super) fn start(app: AppHandle) {
    if MONITOR_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if app
                .state::<crate::app_state::AppState>()
                .shutdown_started
                .load(Ordering::Acquire)
            {
                break;
            }
            let current = app.clone();
            match tokio::task::spawn_blocking(move || recover_once(&current)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => eprintln!("buzz-desktop: runtime restart monitor: {error}"),
                Err(error) => eprintln!("buzz-desktop: runtime restart monitor task: {error}"),
            }
        }
    });
}

fn recover_once(app: &AppHandle) -> Result<(), String> {
    let state = app.state::<crate::app_state::AppState>();
    let _transition = state
        .managed_agent_runtime_transition
        .lock()
        .map_err(|error| error.to_string())?;
    if state.shutdown_started.load(Ordering::Acquire) {
        return Ok(());
    }
    let _store = state
        .managed_agents_store_lock
        .lock()
        .map_err(|error| error.to_string())?;
    let mut records = super::load_managed_agents(app)?;
    let mut runtimes = state
        .managed_agent_processes
        .lock()
        .map_err(|error| error.to_string())?;
    let instance = super::current_instance_id(app);
    let (mut changed, exited) =
        super::sync_managed_agent_processes(&mut records, &mut runtimes, &instance);
    if !exited.is_empty() {
        for pubkey in exited {
            state.clear_agent_session_caches(&pubkey);
        }
        let tracked = runtimes
            .values()
            .map(|runtime| runtime.child.id())
            .collect::<Vec<_>>();
        super::sweep_orphaned_agent_processes(app, &tracked);
    }
    let due: Vec<_> = budgets()
        .lock()
        .map_err(|error| error.to_string())?
        .iter_mut()
        .filter_map(|((owner, key), budget)| {
            (owner == &instance && budget.due(Instant::now())).then(|| key.clone())
        })
        .collect();
    let owner = state
        .keys
        .lock()
        .ok()
        .map(|keys| keys.public_key().to_hex());
    for key in due {
        let Some(record) = records
            .iter_mut()
            .find(|record| record.pubkey == key.pubkey)
        else {
            cancel(&instance, &key);
            continue;
        };
        let active_relay = crate::relay::effective_agent_relay_url(
            &record.relay_url,
            &crate::relay::relay_ws_url_with_override(&state),
        );
        let active = ManagedAgentRuntimeKey::new(record.pubkey.clone(), &active_relay)?;
        if state.shutdown_started.load(Ordering::Acquire)
            || record.backend != super::BackendKind::Local
            || !record.start_on_app_launch
            || active != key
            || runtimes.contains_key(&key)
        {
            cancel(&instance, &key);
            continue;
        }
        let result =
            super::start_managed_agent_process(app, record, &mut runtimes, owner.as_deref());
        if let Ok(mut registry) = budgets().lock() {
            if let Some(budget) = registry.get_mut(&(instance.clone(), key)) {
                budget.attempted(Instant::now(), result.is_ok());
            }
        }
        if let Err(error) = result {
            record.last_error = Some(format!("Automatic restart could not complete: {error}"));
        }
        changed = true;
    }
    if changed {
        super::save_managed_agents(app, &records)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_stop_cancels_only_its_exact_instance_and_relay_pair() {
        let instance = uuid::Uuid::new_v4().to_string();
        let key =
            ManagedAgentRuntimeKey::new("ab".repeat(32), "wss://first.test").expect("first scope");
        let other =
            ManagedAgentRuntimeKey::new("ab".repeat(32), "wss://second.test").expect("other relay");
        unexpected_exit(&instance, &key);
        unexpected_exit(&instance, &other);
        unexpected_exit("different-instance", &key);
        cancel(&instance, &key);
        {
            let registry = budgets().lock().expect("registry");
            assert!(!registry.contains_key(&(instance.clone(), key.clone())));
            assert!(registry.contains_key(&(instance.clone(), other.clone())));
            assert!(registry.contains_key(&("different-instance".to_owned(), key.clone())));
        }
        cancel(&instance, &other);
        cancel("different-instance", &key);
    }

    #[test]
    fn bulk_stop_cancels_pending_agent_restarts_even_without_a_live_process() {
        let instance = uuid::Uuid::new_v4().to_string();
        let another_instance = uuid::Uuid::new_v4().to_string();
        let first =
            ManagedAgentRuntimeKey::new("cd".repeat(32), "wss://first.test").expect("first");
        let second =
            ManagedAgentRuntimeKey::new("cd".repeat(32), "wss://second.test").expect("second");
        let other =
            ManagedAgentRuntimeKey::new("ef".repeat(32), "wss://first.test").expect("other");
        for key in [&first, &second, &other] {
            unexpected_exit(&instance, key);
        }
        unexpected_exit(&another_instance, &first);
        cancel_agent(&instance, &first.pubkey);
        {
            let registry = budgets().lock().expect("registry");
            assert!(!registry.contains_key(&(instance.clone(), first.clone())));
            assert!(!registry.contains_key(&(instance.clone(), second)));
            assert!(registry.contains_key(&(instance.clone(), other.clone())));
            assert!(registry.contains_key(&(another_instance.clone(), first.clone())));
        }
        cancel(&instance, &other);
        cancel(&another_instance, &first);
    }
}
