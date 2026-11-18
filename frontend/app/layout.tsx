import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ExposureHunter",
  description: "Website security exposure intelligence for authorized assessments",
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body>{children}</body>
    </html>
  );
}
