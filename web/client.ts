// the client class lives here
// once a server has been made, everything that happens while connected to it goes here

export type Server = {
  protocol: string;
  address: string;
  port: number;
  title: string;
  motd: string;
  icon: string;
};

export type Config = {
  server: Server;
  root: HTMLElement;
};

export type Result =
  | { success: true }
  | { success: false; err: unknown };

export class Client {
  server: Server;
  root: HTMLElement;
  constructor({ server, root }: Config) {
    // server: { protocol, address, port, title, motd, icon }
    this.server = server;
    // root: HTMLElement
    this.root = root;
  }

  async connect(): Promise<Result> {
    return { success: true };
    // return { success: false, err };
  }
}
