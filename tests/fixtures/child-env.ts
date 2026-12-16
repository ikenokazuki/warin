// A child for runInChild that answers with the names of the environment variables it sees.
import { serialize } from "bun:jsc";

await Bun.stdin.arrayBuffer();
await Bun.write(Bun.stdout, serialize(Object.keys(process.env), { binaryType: "nodebuffer" }));
