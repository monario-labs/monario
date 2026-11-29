import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const config = readFileSync(new URL("../nginx.conf", import.meta.url), "utf8");

function logFormat() {
  const match = config.match(/log_format\s+([A-Za-z0-9_]+)\s+(['"])([\s\S]*?)\2\s*;/);
  assert.ok(match, "nginx.conf must define a log_format for access logging");
  return {name: match[1], value: match[3]};
}

test("access log keeps only method, path, status and duration", () => {
  const {value} = logFormat();
  const variables = new Set((value.match(/\$[A-Za-z0-9_]+/g) ?? []).map(token => token.slice(1)));

  assert.deepEqual(
    [...variables].sort(),
    ["request_method", "request_time", "status", "uri"],
    "access log format must contain exactly method, normalized URI, status and duration",
  );
  for (const banned of [
    "request", "request_uri", "args", "query_string", "is_args",
    "remote_addr", "binary_remote_addr", "http_x_forwarded_for",
  ]) {
    assert.equal(variables.has(banned), false, `access log must not log $${banned}`);
  }
  assert.equal(variables.has("uri"), true);
  assert.doesNotMatch(value, /\$request_uri|\$remote_addr|\$args|\$query_string/);
});

test("server uses the privacy-preserving format for access logs", () => {
  const {name} = logFormat();
  assert.ok(
    config.indexOf("log_format") < config.indexOf("server {"),
    "log_format must be defined at http level before the server block",
  );

  const access = config.match(/access_log\s+(\S+)\s+([A-Za-z0-9_]+)\s*;/);
  assert.ok(access, "server must set an explicit access_log");
  assert.equal(access[2], name);
});
