import type { Metadata } from "next";
import localFont from "next/font/local";
import { Providers } from "@/components/providers";
import "./globals.css";

// Inter and JetBrains Mono are SIL Open Font License 1.1. The files are
// served from this build so a closed network never calls a font CDN.
const inter = localFont({
  src: "./fonts/InterVariable.woff2",
  variable: "--font-inter",
  weight: "100 900",
  display: "swap",
});
const jetbrains = localFont({
  src: "./fonts/JetBrainsMonoVariable.woff2",
  variable: "--font-jetbrains",
  weight: "100 900",
  display: "swap",
});

export const metadata: Metadata = {
  title: "Shapoclyack",
  description: "MSSP and Enterprise Vulnerability Management dashboard",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <head>
        {/* Blocking same-origin file so the saved theme is applied before
            paint. Not inline, so script-src can stay 'self'. */}
        {/* eslint-disable-next-line @next/next/no-sync-scripts */}
        <script src="/appearance-boot.js" />
      </head>
      <body className={`${inter.variable} ${jetbrains.variable} antialiased`}>
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
