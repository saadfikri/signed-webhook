// Reads the messages of compare.py and says what the published JavaScript library answers: `A` or `-`, and its signature.
import { readFileSync, writeFileSync } from "node:fs";
import { Webhook } from "./node_modules/standardwebhooks/dist/index.mjs";

const input = readFileSync(process.argv[2]), out = [];
const text = new TextDecoder("utf-8", { ignoreBOM: true }), real = Date.now;
let at = 0, now = 0;
Date.now = () => now * 1000;
const number = () => { const n = input.readUInt32BE(at); at += 4; return n; };
const field = () => { const n = number(), f = input.subarray(at, at + n); at += n; return f; };
while (at < input.length) {
  now = Number(input.readBigUInt64BE(at)); at += 8;
  const keys = []; for (let n = number(); n > 0; n--) keys.push(new Webhook(new Uint8Array(field()), { format: "raw" }));
  // Headers of the same name: the last one stays, as in an object that a server would fill.
  const headers = {}; for (let n = number(); n > 0; n--) { const name = text.decode(field()); headers[name] = text.decode(field()); }
  const body = field(), id = text.decode(field()), stamp = Number(field().toString()), signed = field();
  let answer = "-";
  for (const k of keys) try { k.verify(body, headers, { jsonParse: false }); answer = "A"; } catch {}
  out.push(answer + keys[0].sign(id, new Date(stamp * 1000), signed));
}
writeFileSync(process.argv[3], out.join(""), "latin1");
