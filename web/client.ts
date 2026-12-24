// the client class lives here
// once a server has been made, everything that happens while connected to it goes here

type Server = {
  protocol: string;
  address: string;
  port: number;
  title: string;
  motd?: string;
  icon?: string;
  state: ConnectionState;
};

enum ConnectionState { Disconnected, Connected, Connecting, Reconnecting, Error };

enum MessageState { Pending, Sent, Delivered, Read, Failed };

enum TransactionType { Message, MessageEdit, MessageReact, MessageUnreact, MessageDelete, PushProfile, PushStatus, PushTyping, ReadReceipt };

enum TransactionState { Pending, Sent, Failed };

export type Config = {
  server: Server;
  root: HTMLElement;
};

type Result<T = void> =
  | { success: true; data: T }
  | { success: false; err: unknown };

type Status = {
  text: string;
  expiry?: Date;
  lastUpdated: Date;
}

type Reaction = {
  text: string;
  timestamp: Date;
  // no lstamp because reaction order doesnt matter
  sender: number; // user who added the reaction
}

type Attachment = {
  aid: number;
  url: string;
  name: string;
  mimeType: string;
  size: number;
};

type Message = { // this is a decrypted & decoded message that'll be rendered
  id: number;
  nonce?: string; // local message id to avoid duping
  text: string;
  timestamp: Date; // time when it was received by server
  lstamp: Date; // local time of the sender when sending message, used to retain message order
  sender: number; // uid
  replyTo?: number; // message id
  reactions: Reaction[];
  attachments?: Attachment[];
  mentions: number[]; // list of uids being mentioned
  editedAt?: Date;
  deleted?: boolean;
  pinned?: boolean;
  state: MessageState;
}

type Transaction = {
  id: number;
  type: TransactionType;
  state: TransactionState;
  payload: string;
  context: number; // the chat this Transaction is bound to
  timestamp: Date; // server time
  lstamp: Date; // local time
};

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

type Role = {};

type User = {
  uid: number;
  role: Role;
  joined: Date;
  muted?: boolean;
};

type Session = {
  token: string;
  refreshToken: string;
  did: number; // device id
  renewAt?: Date;
};

export type Account = {
  id: number;
  username: string;
  displayName: string;
  status?: Status;
  pfp?: string;
  lastUpdated: Date;
  session?: Session;
  blocked: number[];
  outgoing: Transaction[];
  incoming: Transaction[];
  chats: Chat[];
}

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
    return { success: true, data: undefined };
    // return { success: false, err };
  }
}
