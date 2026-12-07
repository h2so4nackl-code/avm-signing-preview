// Appended to a temporary copy of the user's SDK stock wallet source.
// Exercises only the stock wallet's body decoder. No signing or network.
fn probe_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for byte in bytes { write!(&mut out, "{byte:02x}").unwrap(); }
    out
}

fn main() {
    for name in std::env::args_os().skip(1) {
        let raw = std::fs::read(name).unwrap();
        let Some((intent, callback)) = length_prefixed(&raw).and_then(send_intent) else {
            println!("REJECTED");
            continue;
        };
        let amounts = intent.extra.iter()
            .map(|x| format!("{}:{}", x.currency_id, x.amount))
            .collect::<Vec<_>>().join(",");
        println!("{}:{}|0x{:016x}|{}|{}|{}|{}",
            probe_hex(&intent.destination.dapp_id),
            probe_hex(&intent.destination.account_id),
            intent.method_id, intent.fuel_fee_shells, u8::from(callback), amounts,
            probe_hex(&intent.body));
    }
}
