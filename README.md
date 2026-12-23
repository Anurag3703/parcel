# Parcel

Private file transfer between your own devices. Files are encrypted on the sending device, held in Cloudflare R2, and can't be downloaded after 24 hours (deleted from storage within about 15 minutes of that).

## Deploy
1. Turn on R2 in Cloudflare: Storage & databases > R2 > Overview.
2. Upload everything in this folder to a private GitHub repository.
3. Cloudflare: Workers & Pages > Create application > Import a repository. Keep the project name `parcel`. Build command: empty. Deploy command: `npx wrangler deploy`.
4. Open the Worker > Settings > Variables and Secrets > Add. Type: Secret. Name: `SETUP_CODE`. Value: at least 12 characters, private. Deploy.

The database and bucket named in `wrangler.jsonc` must exist in your Cloudflare account. Notification keys and tables are created automatically.

## Use
- First device: open the site, choose "This is my first device", enter the setup code.
- Other devices: "Add a device" on a paired one, then scan or type the code.
- iPhone/iPad (16.4+): add to the Home Screen first, open it from there, then pair.
- Lost every device: use the setup code again to start over. Waiting files are removed.

## What Cloudflare can see
File contents, names and types are encrypted. Device names, file sizes and transfer times are not.
