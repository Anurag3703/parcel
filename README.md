# Parcel

Private file transfer between your own devices. Files are encrypted on the sending device, held in Cloudflare R2, and can't be downloaded after 24 hours (deleted from storage within about 15 minutes of that).

## Deploy
1. Turn on R2 in Cloudflare: Storage & databases > R2 > Overview.
2. Upload everything in this folder to a private GitHub repository.
3. Cloudflare: Workers & Pages > Create application > Import a repository. Keep the project name `parcel`. Build command: empty. Deploy command: `npx wrangler deploy`.
4. Open the site straight away and create your passkey. The first passkey becomes the owner, and registration then closes.

The database and bucket named in `wrangler.jsonc` must exist in your Cloudflare account. Notification keys and tables are created automatically.

## Use
- First device: "Set up with Face ID". This creates one passkey (needs iOS 18 / macOS 15 or a current Chrome).
- Other devices: open the site and continue with the same passkey, or tap "Ask to join" and allow it on a connected device after checking the number matches.
- iPhone/iPad: add to the Home Screen first, then open it from there.
- Lost the passkey and every device: `DELETE FROM passkeys; DELETE FROM devices;` in the D1 console, then set up again.

## Staying free
Parcel refuses uploads above 5 GB waiting, and pauses at 80% of R2's monthly free operations (counted in D1).

## What Cloudflare can see
File contents, names and types are encrypted. Device names, file sizes and transfer times are not.

PDFs are shown with [PDF.js](https://mozilla.github.io/pdf.js/) (Apache 2.0), kept in `public/vendor`.
