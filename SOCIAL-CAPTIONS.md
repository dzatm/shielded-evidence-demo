# Social captions — Shielded Evidence Attestations demo video

Video: `demo-video.mp4` (74s, 1920×1080, faceless, captions only)
Drive (public): https://drive.google.com/file/d/1JAzKzo_ogHA45oaAB2dTIAltYhZAABoG/view?usp=drivesdk
Repo: https://github.com/dzatm/shielded-evidence-demo
Anchor tx (Zcash testnet): `2276275caf9218b691cdcee8878c4ba9f8ae9d10229295d44964295d98b37ca3` — block 4,699,602
Explorer: https://zexplorer.app/testnet/tx/2276275caf9218b691cdcee8878c4ba9f8ae9d10229295d44964295d98b37ca3
Grant application: https://github.com/ZcashCommunityGrants/zcashcommunitygrants/issues/622

---

## X (English) — paste-ready

Private evidence. Public proof. 🛡️

I built a working demo that anchors an evidence bundle's SHA-256 hash inside a Zcash shielded memo — then verifies it later against the on-chain anchor.

Live on Zcash testnet: block 4,699,602, verify → ok: true ✅

Open source: https://github.com/dzatm/shielded-evidence-demo

#Zcash #ZEC #Privacy #OpenSource #BuildInPublic

---

## LinkedIn (English) — paste-ready

Private evidence. Public proof.

I just shipped a working proof-of-work demo for my Zcash Community Grants application (#622): **Shielded Evidence Attestations**.

The problem: AI agents and researchers produce claims we're asked to trust. Publishing all the evidence destroys legitimate privacy (whistleblower material, unpublished data, proprietary inputs) — but "just trust me" isn't verification either.

The demo, live on Zcash testnet:
1. Hash an evidence bundle (SHA-256 over canonical JSON)
2. Anchor the hash in a Zcash shielded memo (Sapling) — only the hash goes on-chain, inside an encrypted memo
3. Verify later: recompute the hash, read the memo back with the viewing key, compare → `ok: true`

Anchor transaction: block 4,699,602 · tx 2276275caf9218b691cdcee8878c4ba9f8ae9d10229295d44964295d98b37ca3

What it proves: the evidence existed, byte-for-byte unchanged, no later than that block — without the evidence itself ever leaving the owner's hands.

Open source (MIT): https://github.com/dzatm/shielded-evidence-demo
Grant application: https://github.com/ZcashCommunityGrants/zcashcommunitygrants/issues/622

#Zcash #Privacy #OpenSource #Cryptography #BuildInPublic

---

## TikTok (Bahasa Indonesia) — paste-ready

Bukti rahasia, tapi bisa dibuktikan publik? Bisa. 🛡️

Ini demo yang baru aku bangun: hash dari sebuah "evidence bundle" (kumpulan bukti + klaim + hasil verifikasi) aku tanam di dalam memo shielded Zcash. Isi buktinya tetap privat — yang masuk blockchain cuma hash-nya, terenkripsi.

Nanti siapa pun bisa verifikasi: hitung ulang hash-nya, cocokkan dengan yang on-chain → terbukti bukti itu sudah ada dan tidak berubah sejak block tertentu. Di demo ini: block 4.699.602, hasil verify: ok: true ✅

Ini bukti kerja buat aplikasi grant Zcash Community Grants #622. Kode-nya open source:
https://github.com/dzatm/shielded-evidence-demo

#Zcash #ZEC #Kripto #Privacy #OpenSource #Coding #BuildInPublic #Blockchain
