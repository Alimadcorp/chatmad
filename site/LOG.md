## log.alimad.co docs

`log.alimad.co` exposes a channel based logging API. text data can only be appended to the previous logs, and then there are separate channels where you can log to.

### to use:

`GET /api/log`:
    
parameters: channel, text, status?, country?

200 response: `{ status: 1 }`

example call:
`GET https://log.alimad.co/api/log?channel=comments:chatmad-blog-1&text=hii`

response: `{ status: 1 }`

`GET /api/pull`:

parameters: channel, pwd?

200 response: 

```json
{
"status": "success",
"logs": [
    {
        "channel": "comments:chatmad-blog-1",
        "country": ".",
        "status": "OK",
        "text": "hiii",
        "time": "2026-12-08T18:09:20.339Z"
    }
]
```
