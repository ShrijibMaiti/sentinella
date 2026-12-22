import Faq from '../components/landing/Faq.jsx'
import FlowSection from '../components/landing/FlowSection.jsx'
import Footer from '../components/landing/Footer.jsx'
import Hero from '../components/landing/Hero.jsx'
import SecurityNote from '../components/landing/SecurityNote.jsx'
import ThreeClassStrip from '../components/landing/ThreeClassStrip.jsx'
import TopBar from '../layout/TopBar.jsx'

export default function Landing() {
  return (
    <div id="top">
      <TopBar />
      {/* The page frame: hairlines down both sides, every section ruled across it. */}
      <div className="mx-auto max-w-[78rem] md:border-x md:border-line">
        <main>
          <Hero />
          <ThreeClassStrip />
          <FlowSection />
          <SecurityNote />
          <Faq />
        </main>
        <Footer />
      </div>
    </div>
  )
}
