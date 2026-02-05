import type { Metadata } from "next";
import Script from "next/script";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "zkLogin Smart Wallet | Secure Account Abstraction",
  description: "A secure smart contract wallet powered by zero-knowledge proofs and Google authentication. No seed phrases, no passwords - just simple and secure Web3 access.",
  keywords: ["zkLogin", "smart wallet", "account abstraction", "zero-knowledge", "Web3", "blockchain", "Ethereum"],
  authors: [{ name: "zkLogin Team" }],
  creator: "zkLogin Smart Wallet",
  publisher: "zkLogin",
  formatDetection: {
    email: false,
    address: false,
    telephone: false,
  },
  metadataBase: new URL(process.env.NEXT_PUBLIC_NGROK_URL || 'http://localhost:3000'),
  openGraph: {
    title: "zkLogin Smart Wallet",
    description: "Secure account abstraction powered by zero-knowledge proofs",
    type: "website",
    siteName: "zkLogin Smart Wallet",
  },
  twitter: {
    card: "summary_large_image",
    title: "zkLogin Smart Wallet",
    description: "Secure account abstraction powered by zero-knowledge proofs",
  },
  robots: {
    index: false, // Set to true for production
    follow: false, // Set to true for production
    googleBot: {
      index: false,
      follow: false,
    },
  },
  viewport: {
    width: "device-width",
    initialScale: 1,
    maximumScale: 1,
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <head>
        {/* Security headers */}
        <meta httpEquiv="X-Content-Type-Options" content="nosniff" />
        <meta httpEquiv="X-Frame-Options" content="DENY" />
        <meta httpEquiv="X-XSS-Protection" content="1; mode=block" />
        <meta httpEquiv="Referrer-Policy" content="strict-origin-when-cross-origin" />
        
        {/* Preconnect to Google APIs for better performance */}
        <link rel="preconnect" href="https://accounts.google.com" />
        <link rel="dns-prefetch" href="https://accounts.google.com" />
        
        {/* Load Google Sign-In API */}
        <Script 
          src="https://accounts.google.com/gsi/client" 
          strategy="beforeInteractive"
          id="google-gsi"
        />
        
        {/* Theme color for mobile browsers */}
        <meta name="theme-color" content="#1f2937" />
        <meta name="msapplication-TileColor" content="#1f2937" />
      </head>
      <body
        className={`${geistSans.variable} ${geistMono.variable} antialiased min-h-screen bg-gradient-to-br from-gray-900 to-black`}
      >
        <noscript>
          <div style={{
            position: 'fixed',
            top: 0,
            left: 0,
            width: '100%',
            backgroundColor: '#dc2626',
            color: 'white',
            textAlign: 'center',
            padding: '1rem',
            zIndex: 9999
          }}>
            This application requires JavaScript to function properly. Please enable JavaScript in your browser.
          </div>
        </noscript>
        {children}
      </body>
    </html>
  );
}
