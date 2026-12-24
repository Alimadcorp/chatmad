// main script
// manages server creation, selection and site-level tasks

// imports
import { Client } from "./client.js";
import type { Config } from "./client.js";

const createClient = async (config: Config) => {
  const client = new Client(config);
  const result = await client.connect();
  return { client, result };
};
