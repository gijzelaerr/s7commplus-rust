//! Subscribes to a tag and prints its changes.
//!
//! `cargo run --example subscribe -- 192.168.0.10 Motor.speed`

use std::time::Duration;

use s7commplus::subscription::{SubscriptionItem, SubscriptionSettings};
use s7commplus::{Client, ConnectOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [host, name] = args.as_slice() else {
        return Err("usage: subscribe HOST TAG".into());
    };
    let mut client = Client::connect(host, &ConnectOptions::default())?;
    let tag = client
        .browse()?
        .into_iter()
        .find(|tag| &tag.name == name)
        .ok_or("no such tag")?;
    let item = SubscriptionItem::from_access_sequence(&tag.access_sequence).map_err(|e| e.0)?;
    let id = client.create_subscription(&[item], SubscriptionSettings::default())?;
    for notification in client.subscription_notifications(id, Duration::from_secs(30), Some(10)) {
        let notification = notification?;
        println!(
            "#{} {:02x?}",
            notification.sequence_number, notification.values
        );
    }
    client.delete_subscription(id)?;
    client.disconnect();
    Ok(())
}
