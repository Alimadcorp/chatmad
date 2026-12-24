// main script
// manages server creation, selection and site-level tasks

// imports
import { Client } from "./client";
import type { Config } from "./client";

const createClient = async (config: Config) => {
  const client = new Client(config);
  const result = await client.connect();
  return { client, result };
};
