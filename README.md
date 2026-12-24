## chatmad is an end-to-end encrypted communication platform

join [#chatmad](https://hackclub.enterprise.slack.com/archives/C0CNP3VEV4H) on Slack!

view the project on [voyage](https://voyage.hackclub.com/projects/1586)

objectives: a lightweight, post-quantum & post-compromise secure, serverless, scalable, self-hostable, powerful and yet convinient app

this repository contains:

```
.
├── app
├── desktop
├── tui
├── server
├── web
├── site
├── docs
├── slackbot
├── research
├── LICENSE
├── SECURITY.md
└── README.md
```

`app` contains the Flutter application for Android and iOS

`desktop` contains the Rust/C++ standalone desktop app for Windows & Linux

`tui` contains the terminal-user-interface client written in Rust/GO

`server` handles forwarding and data storage, built with Rust, database: SpacetimeDB (and sqlite on self-hosted solutions). All communication is exposed by websocket

`web` contains the entire web client written in HTML, CSS, and TS

`site` contains the Nuxt/Next web app to serve as a homepage for chatmad

`docs` contains the cryptographic spec, and the rest of documentation written in TeX

`slackbot` irrelevant | contains a slackbot that notifies in a private slack channel when commits are made, devlogs are posted, and forwards announcements to other channels

`research` contains a collection of external resources i used to study the Signal protocol

## cryptographic design

we want to have the X3DH to work with an ML-KEM instead of an elliptic curve diffie hellman, and use it both in asynchronous peer-to-peer and synchronous client-server communication, forming a double-layered security. The need for an encryption above TLS is because 1. Local network servers don’t run HTTPS and 2. This provides fool-proof security against harvest-now decrypt-later without redesigning the underlying handshakes

## build & run or self-hosting

instructions are present in the README.md of each subfolder

## author

this is a project by me, [Muhammad Ali](https://alimad.co), the idea for this originated quite before August 2025, when a friend of mine told me that their Slack client would take too much memory, so they'd rather keep it shut down. which brought me to question, why can chatting apps not be convinient and lightweight at the same time?

## ysws

this project would be shipped to [voyage.hackclub.com](https://voyage.hackclub.com)

and we'll also apply to [fellows.hackclub.com](https://fellows.hackclub.com)

## are you stupid?   

yess i am any doubts?

i know, some of it sounds like a lot but I have high hopes for this project, and whether or not a team forms, we’ll inshallah be releasing our first testing round by march next year. also, I’m only 6 clicks away from making some random ai to code it out, but the reason i’m doing this is because what I want to have shipped is not only a valuable service, but a memorable one, and that is not possible without human effort.

## ai disclosure

help from ai and many other digital resources was taken during research and while trying to understand stuff

## contributing

make a pull request and i'll prolly check and merge within a week. drop me an email if you want to be added as a contributor to the repo, or for any queries. 

[[website]](https://alimad.co)
[[contact]](https://alimad.co/contact)

## made with love by alimad, abdulrahman, rahambilol, ali sarwar, arman, farhan, abdul sami, hashir & samia