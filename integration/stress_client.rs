//! The stress client `integration/stress.py` runs: `stress HOST PORT SECONDS SEED`. It writes and reads back
//! data, reads several items at once and asks for CPU information until SECONDS have passed, connects again when
//! the connection is gone, and prints what happened as one line of JSON.

use std::time::{Duration, Instant};

use s7commplus::client::DbRange;
use s7commplus::tls::TlsOptions;
use s7commplus::{Client, ConnectOptions, Error};

const DB: u16 = 2;
const DB_SIZE: usize = 65536;
const LONGEST: usize = 700;

struct Stress {
    state: u64,
    start: usize,
    /// What the last successful write left at `start`.
    written: Vec<u8>,
    mismatches: usize,
    wrong_size: usize,
}

impl Stress {
    fn below(&mut self, bound: usize) -> usize {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        (self.state % bound as u64) as usize
    }

    fn compare(&mut self, got: &[u8], start: usize, size: usize) {
        if got.len() != size {
            self.wrong_size += 1;
        } else if got != &self.written[start..start + size] {
            self.mismatches += 1;
        }
    }

    fn write_and_read(&mut self, client: &mut Client) -> Result<(), Error> {
        self.written.clear();
        let size = 1 + self.below(LONGEST);
        let data: Vec<u8> = (0..size).map(|_| self.below(256) as u8).collect();
        self.start = self.below(DB_SIZE - size);
        client.db_write(DB, self.start as u32, &data)?;
        self.written = data;
        let got = client.db_read(DB, self.start as u32, size as u32)?;
        self.compare(&got, 0, size);
        Ok(())
    }

    fn read_items(&mut self, client: &mut Client) -> Result<(), Error> {
        let length = self.written.len();
        if length < 8 {
            return self.write_and_read(client);
        }
        let mut items = Vec::new();
        for _ in 0..5 {
            let count = 1 + self.below(length.min(200));
            items.push((self.below(length - count + 1), count));
        }
        let ranges: Vec<_> = items
            .iter()
            .map(|&(offset, count)| DbRange {
                db: DB,
                start: (self.start + offset) as u32,
                size: count as u32,
            })
            .collect();
        let got = client.db_read_multi(&ranges)?;
        if got.len() != items.len() {
            self.wrong_size += 1;
            return Ok(());
        }
        for ((offset, count), data) in items.into_iter().zip(got) {
            self.compare(&data.map_err(Error::Item)?, offset, count);
        }
        Ok(())
    }

    fn information(&mut self, client: &mut Client) -> Result<(), Error> {
        match self.below(3) {
            0 => client.get_cpu_state().map(|_| ()),
            1 => client.get_plc_time().map(|_| ()),
            _ => client.list_datablocks().map(|_| ()),
        }
    }
}

/// The options of the session STRESS_SESSION names: plain, sessionkey or tls:SHA256.
fn options(port: u16) -> ConnectOptions {
    let session = std::env::var("STRESS_SESSION").unwrap_or_default();
    // One item in each request, so that one read has several of them on their way at once.
    let mut options = ConnectOptions::new()
        .max_items_per_request(1)
        .port(port)
        .timeout(Duration::from_secs(2))
        .request_timeout(Duration::from_millis(500));
    if let Some(hex) = session.strip_prefix("tls:") {
        let byte = |i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("SHA-256");
        options = options.tls(TlsOptions::new().certificate_sha256(std::array::from_fn(byte)));
    } else if session == "sessionkey" {
        options.test_key2 = Some(std::array::from_fn(|i| 100 + i as u8));
    }
    options
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [host, port, seconds, seed] = &args[..] else {
        eprintln!("usage: stress HOST PORT SECONDS SEED");
        std::process::exit(2);
    };
    let options = options(port.parse().expect("PORT"));
    let end = Instant::now() + Duration::from_secs_f64(seconds.parse().expect("SECONDS"));
    let mut stress = Stress {
        state: seed
            .parse::<u64>()
            .expect("SEED")
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            | 1,
        start: 0,
        written: Vec::new(),
        mismatches: 0,
        wrong_size: 0,
    };
    let (mut ok, mut errors, mut connects, mut slowest, mut recovered) = (0, 0, 0, 0, false);
    let mut unexpected: Vec<String> = Vec::new();
    let mut client: Option<Client> = None;
    while Instant::now() < end {
        let began = Instant::now();
        let result = match client.as_mut().filter(|c| c.is_connected()) {
            None => {
                connects += 1;
                Client::connect(host, &options).map(|c| client = Some(c))
            }
            Some(c) => match stress.below(500) {
                0 => {
                    c.disconnect();
                    Ok(())
                }
                1..250 => stress.write_and_read(c),
                250..400 => stress.read_items(c),
                _ => stress.information(c),
            },
        };
        slowest = slowest.max(began.elapsed().as_millis());
        recovered = result.is_ok();
        match result {
            Ok(()) => ok += 1,
            Err(e) => {
                errors += 1;
                if matches!(e, Error::Argument(_)) {
                    unexpected.push(format!("{e:?}"));
                }
                eprintln!("{e}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    println!(
        "{{\"ok\": {ok}, \"errors\": {errors}, \"connects\": {connects}, \"mismatches\": {}, \"wrong_size\": {}, \
         \"unexpected\": [{}], \"slowest_ms\": {slowest}, \"recovered\": {recovered}}}",
        stress.mismatches,
        stress.wrong_size,
        unexpected
            .iter()
            .map(|e| format!("\"{}\"", e.replace(['"', '\\'], "'")))
            .collect::<Vec<_>>()
            .join(", "),
    );
}
