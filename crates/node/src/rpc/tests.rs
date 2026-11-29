use super::*;

fn token() -> [u8; TOKEN_BYTES] {
    [0x11; TOKEN_BYTES]
}

fn call(node: &Node, request: serde_json::Value) -> serde_json::Value {
    let line = serde_json::to_vec(&request).unwrap();
    let bytes = handle_request(node, &line);
    assert!(bytes.len() <= MAX_RESPONSE);
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn token_parsing_is_strict_and_rejects_zero() {
    let text = "11".repeat(32);
    assert_eq!(parse_token(text.as_bytes()).unwrap(), token());
    assert_eq!(
        parse_token((text.clone() + "\n").as_bytes()).unwrap(),
        token()
    );
    assert_eq!(
        parse_token((text.clone() + "\r\n").as_bytes()).unwrap(),
        token()
    );
    for bad in [
        String::new(),
        "11".into(),
        "11".repeat(31),
        "11".repeat(33),
        "AA".repeat(32),
        "00".repeat(32),
        text.clone() + "\n\n",
        text + " ",
    ] {
        assert!(parse_token(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

#[test]
fn constant_time_comparison_is_exact() {
    assert!(constant_time_eq(&[7; 32], &[7; 32]));
    let mut other = [7; 32];
    other[31] ^= 1;
    assert!(!constant_time_eq(&[7; 32], &other));
    assert!(!constant_time_eq(&[0; 32], &[1; 32]));
}

#[test]
fn bind_policy_requires_loopback_or_explicit_remote_and_a_real_port() {
    let loopback: SocketAddr = "127.0.0.1:9000".parse().unwrap();
    let remote: SocketAddr = "192.0.2.1:9000".parse().unwrap();
    assert!(
        Config {
            bind: loopback,
            token: token(),
            allow_remote: false,
        }
        .validate()
        .is_ok()
    );
    assert!(
        Config {
            bind: remote,
            token: token(),
            allow_remote: false,
        }
        .validate()
        .is_err()
    );
    assert!(
        Config {
            bind: remote,
            token: token(),
            allow_remote: true,
        }
        .validate()
        .is_ok()
    );
    for bind in [
        "0.0.0.0:9000".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        "239.1.1.1:9000".parse().unwrap(),
    ] {
        assert!(
            Config {
                bind,
                token: token(),
                allow_remote: true,
            }
            .validate()
            .is_err()
        );
    }
    assert!(
        Config {
            bind: loopback,
            token: [0; TOKEN_BYTES],
            allow_remote: false,
        }
        .validate()
        .is_err()
    );
}

#[test]
fn read_only_methods_return_bounded_public_data() {
    let (_dir, node) = crate::tests::node();
    let tip = node.source().chain().unwrap().tip();

    let status = call(&node, serde_json::json!({"id": 1, "method": "status"}));
    assert_eq!(status["id"], 1);
    assert_eq!(status["ok"], true);
    assert_eq!(status["result"]["tip"], hex(&tip));
    assert_eq!(status["result"]["read_only"], true);
    assert_eq!(status["result"]["mempool_count"], 0);

    let ping = call(&node, serde_json::json!({"id": "p", "method": "ping"}));
    assert_eq!(ping["result"]["pong"], true);
    assert_eq!(ping["id"], "p");

    let mempool = call(&node, serde_json::json!({"id": 2, "method": "mempool"}));
    assert_eq!(mempool["result"]["count"], 0);

    let peers = call(&node, serde_json::json!({"id": 3, "method": "peers"}));
    assert_eq!(peers["result"]["count"], 0);

    let candidates = call(&node, serde_json::json!({"id": 4, "method": "candidates"}));
    assert_eq!(candidates["result"]["untrusted"], true);
    assert_eq!(candidates["result"]["candidates"], serde_json::json!([]));
}

#[test]
fn block_transactions_returns_authenticated_coinbase_and_public_recipient() {
    use crate::tests::{REAL, clock, coinbase_with_script, root};
    use monario_address::{Address, Network, Receiver, TransparentReceiver};
    let _serial = REAL.lock().unwrap();
    let (_dir, mut node) = crate::tests::node();
    let recipient = Address::new(
        Network::Test,
        Receiver::Transparent(TransparentReceiver::PublicKeyHash([7; 20])),
    );
    let chain = node.source().chain().unwrap();
    let candidate = chain.build_template(root().id, 1105, 1_000_000, vec![], |plan| {
        Ok(coinbase_with_script(plan, 100, recipient.script_pubkey().unwrap()))
    }).unwrap();
    let block = monario_chain::wire::encode(&candidate.block, chain.limits(), &crate::V6Verifier)
        .unwrap();
    let block_id = node.import_block(&block, clock(0)).unwrap().id;
    let raw = &node.source().stored_block(block_id).unwrap().transactions[0];
    let expected = hex(&monario_v6::transaction_id(raw).unwrap());
    let call_for = |id: [u8; 32], network: &str| {
        call(&node, json!({
            "id": 1, "method": "block-transactions", "params": {"id": hex(&id), "network": network}
        }))
    };
    let result = call_for(block_id, "test");
    assert_eq!(result["ok"], true);
    let result = &result["result"];
    assert_eq!(result["ids"], json!([expected]));
    assert_eq!(result["transaction_count"], 1);
    assert_eq!(result["header"]["timestamp"], "1105");
    assert_eq!(result["header"]["version"], candidate.block.header.version);
    assert_eq!(result["header"]["bits"], format!("{:08x}", candidate.block.header.bits));
    assert_eq!(result["header"]["merkle_root"], hex(&candidate.block.header.merkle_root));
    assert_eq!(result["header"]["size_bytes"], block.len());
    assert_eq!(result["coinbase_output_count"], 1);
    let output = &result["coinbase_outputs"][0];
    assert_eq!(output["atoms"], "100");
    assert_eq!(output["address"], recipient.encode());
    assert_eq!(call_for(root().id, "test")["error"], "not-found");
    assert_eq!(call_for(block_id, "invalid")["error"], "invalid-params");
    let by_height = call(&node, json!({"id":1,"method":"explorer-hash","params":{"height":"1"}}));
    assert_eq!(by_height["result"]["id"], hex(&block_id));
    let public = call(&node, json!({"id":2,"method":"explorer-transaction",
        "params":{"id":hex(&block_id),"position":0,"offset":0,"network":"test"}}));
    assert_eq!(public["result"]["id"], expected);
    assert_eq!(public["result"]["input_count"], 0);
    assert_eq!(public["result"]["output_count"], 1);
    assert_eq!(public["result"]["outputs"][0]["address"], recipient.encode());
}

#[test]
fn explorer_stats_require_minimum_history_and_match_validated_work() {
    use crate::tests::{REAL, append, root};
    let _serial = REAL.lock().unwrap();
    let (_dir, mut node) = crate::tests::node();

    let initial = call(&node, json!({"id": 1, "method": "explorer-stats"}));
    assert_eq!(initial["ok"], true);
    assert_eq!(initial["result"]["available"], false);
    assert_eq!(initial["result"]["reason"], "insufficient-history");
    assert_eq!(initial["result"]["estimated"], true);
    assert_eq!(initial["result"]["height"], "0");

    let mut parent = root().id;
    for _ in 0..4 {
        parent = append(&mut node, parent, vec![], 0);
    }

    let mut cache = ExplorerBlock::default();
    let line = serde_json::to_vec(&json!({"id": 2, "method": "explorer-stats"})).unwrap();
    let result = serde_json::from_slice::<Value>(&handle_request_cached(&node, &line, &mut cache))
        .unwrap()["result"]
        .clone();
    assert_eq!(result["available"], true);
    assert_eq!(result["estimated"], true);
    assert_eq!(result["height"], "4");
    assert_eq!(result["window_from_height"], "1");
    assert_eq!(result["sample_blocks"], "3");
    assert_eq!(result["minimum_intervals"], 2);
    assert_eq!(result["difficulty_scope"], "expected-hashes-per-block");
    assert!(result["note"].as_str().unwrap().contains("Estimate"));

    let source = node.source();
    let chain = source.chain().unwrap();
    let tip = chain.tip();
    let tip_header = source.indexed_header(tip).unwrap().unwrap();
    let block = source.stored_block(tip).unwrap();
    let expected_difficulty = monario_pow::Target::from_compact(block.header.bits)
        .unwrap()
        .work();
    assert_eq!(result["difficulty"], expected_difficulty.to_string());
    let start_header = source
        .indexed_header(chain.ancestor(tip, 1).unwrap())
        .unwrap()
        .unwrap();
    let seconds = tip_header.timestamp - start_header.timestamp;
    let work = tip_header.work.clone() - start_header.work.clone();
    assert_eq!(result["estimated_hashrate"], (work / seconds).to_string());
    assert_eq!(result["elapsed_seconds"], seconds.to_string());
    let millis = u128::from(seconds) * 1_000 / 3;
    assert_eq!(
        result["average_block_interval_seconds"],
        json!(format!("{}.{:03}", millis / 1_000, millis % 1_000))
    );

    // A new validated tip must not reuse the previous estimate.
    append(&mut node, parent, vec![], 0);
    let next = serde_json::from_slice::<Value>(&handle_request_cached(&node, &line, &mut cache))
        .unwrap()["result"]
        .clone();
    assert_eq!(next["height"], "5");
    assert_eq!(next["available"], true);
}

#[test]
fn explorer_mempool_is_labelled_and_bounded() {
    let (_dir, node) = crate::tests::node();
    let empty = call(&node, json!({"id": 1, "method": "explorer-mempool"}))["result"].clone();
    assert_eq!(empty["unconfirmed"], true);
    assert_eq!(empty["status"], "pending");
    assert_eq!(empty["scope"], "local-mempool-view");
    assert_eq!(empty["count"], 0);
    assert_eq!(empty["transactions"], json!([]));
    assert_eq!(empty["truncated"], false);

    for params in [
        json!({"offset": "0"}),
        json!({"limit": 0}),
        json!({"limit": 25}),
        json!({"offset": 100_001}),
        json!({"unknown": 1}),
        json!({"offset": -1}),
    ] {
        let bad = call(
            &node,
            json!({"id": 2, "method": "explorer-mempool", "params": params}),
        );
        assert_eq!(bad["error"], "invalid-params");
    }
}

#[test]
fn mempool_page_reports_only_pending_identifiers_and_sizes() {
    let page = mempool_page(
        (1u8..=5).map(|index| ([index; 32], usize::from(index) * 10)),
        5,
        1,
        2,
    );
    assert_eq!(page["count"], 5);
    assert_eq!(page["offset"], 1);
    assert_eq!(page["truncated"], true);
    assert_eq!(page["transactions"].as_array().unwrap().len(), 2);
    assert_eq!(page["transactions"][0]["id"], hex(&[2; 32]));
    assert_eq!(page["transactions"][0]["size_bytes"], 20);
    assert!(page["transactions"][0].get("address").is_none());
    assert!(page["transactions"][0].get("raw").is_none());

    let all = mempool_page((1u8..=2).map(|index| ([index; 32], 10)), 2, 0, 10);
    assert_eq!(all["truncated"], false);
    let beyond = mempool_page(std::iter::empty::<([u8; 32], usize)>(), 0, 5, 10);
    assert_eq!(beyond["transactions"], json!([]));
    assert_eq!(beyond["truncated"], false);
}

#[test]
fn hashrate_and_interval_labels_are_deterministic() {
    assert_eq!(human_hashrate("0"), "0 H/s");
    assert_eq!(human_hashrate("999"), "999 H/s");
    assert_eq!(human_hashrate("1000"), "1 kH/s");
    assert_eq!(human_hashrate("1234567"), "1.23 MH/s");
    assert_eq!(human_hashrate("1000000000"), "1 GH/s");
    assert_eq!(format_milliseconds(315, 3), "105.000");
    assert_eq!(format_milliseconds(1, 3), "0.333");
}

#[test]
fn unknown_malformed_and_oversized_requests_fail_generically() {
    let (_dir, node) = crate::tests::node();
    let unknown = call(
        &node,
        serde_json::json!({"id": 5, "method": "not-a-method"}),
    );
    assert_eq!(unknown["ok"], false);
    assert_eq!(unknown["error"], "unknown-method");
    assert_eq!(unknown["id"], 5);

    let invalid = handle_request(&node, b"{not json");
    let value: serde_json::Value = serde_json::from_slice(&invalid).unwrap();
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"], "invalid-json");

    let no_method = call(&node, serde_json::json!({"id": 6}));
    assert_eq!(no_method["error"], "invalid-method");

    let bad_id = handle_request(&node, br#"{"id":{},"method":"status"}"#);
    let value: serde_json::Value = serde_json::from_slice(&bad_id).unwrap();
    assert_eq!(value["error"], "invalid-id");

    let missing = call(
        &node,
        serde_json::json!({"id": 7, "method": "transaction", "params": {}}),
    );
    assert_eq!(missing["error"], "invalid-params");

    let not_found = call(
        &node,
        serde_json::json!({
            "id": 8,
            "method": "block",
            "params": {"id": "00".repeat(32)}
        }),
    );
    assert_eq!(not_found["error"], "not-found");

    let oversized = vec![b'x'; MAX_REQUEST + 1];
    let value: serde_json::Value =
        serde_json::from_slice(&handle_request(&node, &oversized)).unwrap();
    assert_eq!(value["error"], "request-too-large");
}

struct Mock {
    input: Vec<u8>,
    at: usize,
    output: Vec<u8>,
}

impl Read for Mock {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.at >= self.input.len() {
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        }
        let count = (self.input.len() - self.at).min(buffer.len());
        buffer[..count].copy_from_slice(&self.input[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }
}

impl Write for Mock {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.output.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn connection_handshake_framing_and_quotas_are_bounded() {
    let (_dir, node) = crate::tests::node();
    let token = token();

    let mut input = token.to_vec();
    input.extend_from_slice(b"{\"id\":1,\"method\":\"ping\"}\n");
    let mut connection = Connection::new(
        Mock {
            input,
            at: 0,
            output: Vec::new(),
        },
        0,
    );
    connection.poll(&node, &token, 0).unwrap();
    connection.poll(&node, &token, 0).unwrap();
    let output = &connection.stream.output;
    assert_eq!(output[0], 0);
    let line = std::str::from_utf8(&output[1..]).unwrap().trim();
    let value: serde_json::Value = serde_json::from_str(line).unwrap();
    assert_eq!(value["id"], 1);
    assert_eq!(value["result"]["pong"], true);

    let mut wrong = Connection::new(
        Mock {
            input: vec![0; TOKEN_BYTES],
            at: 0,
            output: Vec::new(),
        },
        0,
    );
    assert!(wrong.poll(&node, &token, 0).is_err());

    let mut partial = Connection::new(
        Mock {
            input: token[..16].to_vec(),
            at: 0,
            output: Vec::new(),
        },
        0,
    );
    assert!(partial.poll(&node, &token, 0).is_ok());
    assert!(partial.poll(&node, &token, IDLE_MS + 1).is_err());

    let mut oversized_input = token.to_vec();
    oversized_input.extend_from_slice(&vec![b'x'; MAX_REQUEST + 2]);
    let mut oversized = Connection::new(
        Mock {
            input: oversized_input,
            at: 0,
            output: Vec::new(),
        },
        0,
    );
    let mut rejected = false;
    for _ in 0..16 {
        if oversized.poll(&node, &token, 0).is_err() {
            rejected = true;
            break;
        }
    }
    assert!(rejected);

    let mut many_input = token.to_vec();
    for _ in 0..MAX_REQUESTS_PER_CONNECTION + 1 {
        many_input.extend_from_slice(b"{\"id\":1,\"method\":\"ping\"}\n");
    }
    let mut many = Connection::new(
        Mock {
            input: many_input,
            at: 0,
            output: Vec::new(),
        },
        0,
    );
    let mut rejected = false;
    for _ in 0..16 {
        if many.poll(&node, &token, 0).is_err() {
            rejected = true;
            break;
        }
    }
    assert!(rejected);
}
