# Third-party code

QR encode/decode: ZXing core 3.5.3 subset (com.google.zxing common + qrcode
only), Apache License 2.0, https://github.com/zxing/zxing
Source vendored under app/src/main/java/com/google/zxing/ so it can be audited;
no Google services, no network. Everything else is original.

Display font: Faster One (lightning/speed-style), SIL Open Font License 1.1,
bundled at app/src/main/assets/fonts/FasterOne-Regular.ttf with OFL.txt.
Body text uses the system font.
