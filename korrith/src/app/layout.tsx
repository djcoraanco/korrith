import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";

import { ThemeProvider } from "@/components/theme-provider";

// Self-hosted via next/font: Inter for sans (ui and headings), JetBrains Mono
// for mono (data, labels, instrument readouts). Exposed as the --font-sans and
// --font-mono variables that the sans and mono tokens map to in tailwind.config.
const sans = Inter({ subsets: ["latin"], variable: "--font-sans", display: "swap" });
const mono = JetBrains_Mono({ subsets: ["latin"], variable: "--font-mono", display: "swap" });

export const metadata: Metadata = {
  title: "Korrith Platform",
  description: "The operations surface for Korrith. Clients, websites, security and Argus.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable}`} suppressHydrationWarning>
      {/* The font variables are set on both html and body. next-themes rewrites
          the html class for theming, so carrying them on body too guarantees
          --font-sans and --font-mono are always defined. font-sans applies Inter
          as the default everywhere; mono elements use the font-mono utility. */}
      <body className={`${sans.variable} ${mono.variable} font-sans min-h-screen text-foreground antialiased`}>
        <ThemeProvider
          attribute="class"
          defaultTheme="system"
          enableSystem
          disableTransitionOnChange
        >
          {children}
        </ThemeProvider>
      </body>
    </html>
  );
}
