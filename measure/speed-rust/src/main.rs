use standardwebhooks::Webhook;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
fn main() {
    let hook = Webhook::from_bytes(vec![7u8; 32]).unwrap();
    for (size, rounds) in [(200usize, 200000u32), (2048, 50000), (20480, 8000), (1024000, 200)] {
        let body = vec![97u8; size];
        let mut best = f64::MAX;
        for _ in 0..7 {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
            let mut h = http::HeaderMap::new();
            h.insert("webhook-id", "msg_1".parse().unwrap());
            h.insert("webhook-timestamp", now.to_string().parse().unwrap());
            h.insert("webhook-signature", hook.sign("msg_1", now, &body).unwrap().parse().unwrap());
            let start = Instant::now();
            for _ in 0..rounds { hook.verify(std::hint::black_box(&body), &h).unwrap(); }
            best = best.min(start.elapsed().as_nanos() as f64 / rounds as f64);
        }
        println!("{size} {best:.0}");
    }
}
