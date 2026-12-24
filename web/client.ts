// the client class lives here
// once a server has been made, everything that happens while connected to it goes here

type Server = {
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

type Result =
  | { success: true }
  | { success: false; err: unknown };

type Status = {
  text: string;
  expiry: Date;
  lastUpdated: Date;
}

type Reaction = {
  text: string;
  timestamp: Date;
  // no lstamp because reaction order doesnt matter
  sender: number; // user who added the reaction
}

type Message = { // this is a decrypted & decoded message that'll be rendered
  id: number;
  text: string;
  timestamp: Date; // time when it was received by server
  lstamp: Date; // local time of the sender when sending message, used to retain message order
  sender: number; // uid
  reactions: Reaction[];
  mentions: number[]; // list of uids being mentioned
}

type Transaction = {
  payload: string;
  context: number; // the chat that this transaction is bound to
  timestamp: Date; // time the transaction was received by server
  lstamp: Date; // time the transaction was received/is being sent by me
}

enum ChatType {
  DM, Group, Space
};

type ChatProfile = {
  title: string;
  description: string;
  icon: string;
}

type DM = {
  id: number;
  messages: Message[];
  profile: ChatProfile;
  with: number;
  lastUpdated: Date;
  created: Date;
};

type Group = {
  id: number;
  messages: Message[];
  profile: ChatProfile;
  members: number[];
  lastUpdated: Date;
  joined: Date;
};

type Channel = {
  id: number;
  messages: Message[];
  members: number[];
  lastUpdated: Date;
  joined: Date;
};

type Space = {
  sid: number; // space id
  profile: ChatProfile;
  channels: Channel[];
  lastUpdated: Date;
  joined: Date;
};

type Chat =
  | { type: ChatType.DM; bound: DM }
  | { type: ChatType.Group; bound: Group }
  | { type: ChatType.Space; bound: Space };

type Account = {
  id: number;
  username: string;
  displayName: string;
  status: Status;
  pfp: string;
  lastUpdated: Date;
  outgoing: Transaction[];
  incoming: Transaction[];
  chats: Chat[];
};

type Usermap = {

}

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
