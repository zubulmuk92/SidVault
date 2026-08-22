import { ComparisonTable } from "@/components/ComparisonTable";
import { Footer } from "@/components/Footer";
import { Hero } from "@/components/Hero";
import { InstallSection } from "@/components/InstallSection";
import { KeySlots } from "@/components/KeySlots";
import { Nav } from "@/components/Nav";
import { ProofStats } from "@/components/ProofStats";

export default function Home() {
  return (
    <>
      <Nav />
      <main>
        <Hero />
        <KeySlots />
        <ProofStats />
        <ComparisonTable />
        <InstallSection />
      </main>
      <Footer />
    </>
  );
}
