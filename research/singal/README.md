## singal

`singal` is a demo of the Signal protocol, an end-to-end encrypted client that supports messaging text and images through the browser, generated using Gemini Hydrogen Medium. Live demo at https://testing.chat.alimad.co. Although it is quite good by itself, i'll be using this to learn how to make my own.

## contents

```
.
├── package.json
├── public
│   ├── client.js
│   └── index.html
├── server.js
└── storage
    ├── messages.json
    └── users.json
```

## run and deploy

first, install: `npm install`

run: `npm run dev` or `node index.js`

deploy to Vercel: `vercel --prod`
