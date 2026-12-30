// Zero-dependency WebAssembly linear-memory bridge for lanlock-workers-wasm (`FR-070`).
// Supplies Cloudflare Workers' CSPRNG (`crypto.getRandomValues`) to Rust `getrandom`.

import wasmModule from "./lanlock_workers_wasm.wasm";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

let instancePromise = null;

async function getInstance() {
  if (!instancePromise) {
    let memoryRef = null;
    const imports = {
      env: {
        fill_random(ptr, len) {
          if (!memoryRef || len <= 0) return 0;
          const view = new Uint8Array(memoryRef.buffer, ptr, len);
          // WebCrypto getRandomValues supports up to 65536 bytes per call.
          for (let offset = 0; offset < len; offset += 65536) {
            const chunkLen = Math.min(65536, len - offset);
            crypto.getRandomValues(view.subarray(offset, offset + chunkLen));
          }
          return 0;
        },
      },
    };
    instancePromise = WebAssembly.instantiate(wasmModule, imports).then((inst) => {
      const actual = inst instanceof WebAssembly.Instance ? inst : inst.instance;
      memoryRef = actual.exports.memory;
      return actual;
    });
  }
  return instancePromise;
}

/**
 * Invoke a JSON-framed WASM dispatch entrypoint (`beacon_dispatch` or `watchdog_dispatch`).
 * @param {"beacon_dispatch" | "watchdog_dispatch"} fnName
 * @param {object} inputObj
 * @returns {Promise<object>}
 */
export async function callWasmDispatch(fnName, inputObj) {
  const inst = await getInstance();
  const { memory, alloc, dealloc } = inst.exports;
  const dispatchFn = inst.exports[fnName];
  if (typeof dispatchFn !== "function") {
    throw new Error(`WASM export '${fnName}' not found`);
  }

  const inputBytes = encoder.encode(JSON.stringify(inputObj));
  const inPtr = alloc(inputBytes.length);
  if (inPtr === 0 && inputBytes.length > 0) {
    throw new Error("WASM alloc failed");
  }
  try {
    new Uint8Array(memory.buffer, inPtr, inputBytes.length).set(inputBytes);
    const packed = BigInt(dispatchFn(inPtr, inputBytes.length));
    const outPtr = Number((packed >> 32n) & 0xffffffffn);
    const outLen = Number(packed & 0xffffffffn);
    if (outPtr === 0 || outLen === 0) {
      throw new Error(`WASM '${fnName}' returned empty response`);
    }
    try {
      const outBytes = new Uint8Array(memory.buffer, outPtr, outLen);
      const jsonText = decoder.decode(outBytes);
      return JSON.parse(jsonText);
    } finally {
      dealloc(outPtr, outLen);
    }
  } finally {
    dealloc(inPtr, inputBytes.length);
  }
}
