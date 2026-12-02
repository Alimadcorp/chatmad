## Notice

No content in this folder counts as "source code". These are just resources i've collected to understand how the Signal protocol works. It may include AI-generated outputs.

## Files

```
.
├── doubleratchet.pdf
├── x3dh.pdf
├── xeddsa.pdf
├── mlkembraid.pdf
├── pqxdh.pdf
├── sesame.pdf
├── signal.vp
├── model-diagram.svg
├── graph.webp
├── hmac.webp
├── singal-rust/
├── singal
│   ├── package.json
│   ├── public
│   │   ├── client.js
│   │   └── index.html
│   ├── server.js
│   └── storage
│       ├── messages.json
│       └── users.json
└── README.md
```

All `.pdf` files from https://signal.org/docs

The `.vp` and `.svg` file is from https://verifpal.com/docs/examples/signal

The `.webp` files are from https://blog.devgenius.io/signal-protocol-in-pictures-66fb35e1a6b5

`singal` is a demo of the Signal protocol, an end-to-end encrypted client that supports messaging text and images through the browser, generated using Gemini Hydrogen Medium. Live demo at https://testing.chat.alimad.co. Although it is quite good by itself, i'll be using this to learn how to make my own.

`singal-rust` is a rust demo of singal! it does the same exact thing as index.js
