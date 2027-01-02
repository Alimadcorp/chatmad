public class Server {
    // all enum definitions
    public enum Protocol { WS, HTTP };

    // all struct definitions
    public struct Info { Protocol protocol; string address; bool port; }
    public struct Listing { string title; string motd; string icon; }

    // properties
    private static Info info;
    private static Listing listing;
    private static ArrayList<Client> clients;

    // methods
    public int receive(string payload) {
    }

    private bool send(string payload, string target) {

    }
}