// Render DOT from stdin to SVG on stdout with the WebAssembly build of Graphviz.
// Used when the dot binary is not installed; needs @hpcc-js/wasm-graphviz on NODE_PATH.
const { Graphviz } = require("@hpcc-js/wasm-graphviz");
let src = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (d) => (src += d));
process.stdin.on("end", async () => {
  const gv = await Graphviz.load();
  process.stdout.write(gv.dot(src, "svg"));
});
