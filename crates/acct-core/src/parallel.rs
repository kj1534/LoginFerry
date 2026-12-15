//! Bounded, ordered I/O fan-out. The caller also drains the queue, so even
//! failure to allocate a worker cannot skip work or leave detached threads.
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) const LIMIT: usize = 4;

pub(crate) fn map<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    if items.len() < 2 {
        return items.iter().map(work).collect();
    }
    let next = AtomicUsize::new(0);
    let drain = || {
        let mut results = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(index) else {
                return results;
            };
            results.push((index, work(item)));
        }
    };
    std::thread::scope(|scope| {
        let workers: Vec<_> = (1..LIMIT.min(items.len()))
            .filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, drain).ok())
            .collect();
        let mut results = drain();
        for worker in workers {
            results.extend(
                worker
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            );
        }
        results.sort_unstable_by_key(|(index, _)| *index);
        results.into_iter().map(|(_, result)| result).collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::SeqCst;

    #[test]
    fn bounds_workers_and_keeps_errors_in_input_order() {
        let active = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let input: Vec<_> = (0..31).rev().collect();
        let results = map(&input, |&n| {
            peak.fetch_max(active.fetch_add(1, SeqCst) + 1, SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(2));
            active.fetch_sub(1, SeqCst);
            if n == 3 {
                Err(n)
            } else {
                Ok(n)
            }
        });
        assert!((2..=LIMIT).contains(&peak.load(SeqCst)));
        assert_eq!(active.load(SeqCst), 0);
        assert_eq!(results[27], Err(3));
        assert_eq!(
            results
                .into_iter()
                .map(|n| n.unwrap_or_else(|n| n))
                .collect::<Vec<_>>(),
            input
        );
    }
}
