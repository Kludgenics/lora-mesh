module lora_regulatory_policy

-- Scaled integer units to fit cleanly inside 11 Int (-1024..1023) without overflow:
--   Bandwidth: units of 10 kHz (e.g., 10 = 100 kHz, 25 = 250 kHz, 50 = 500 kHz, 81 = 812 kHz)
--   ToA / Dwell / Beacon budget: units of 10 ms (e.g., 30 = 300 ms/min = 0.5% beacon budget,
--     40 = 400 ms US FHSS dwell, 197 = 1968 ms LongFast, 360 = 3600 ms EU 0.1%, 467 = 4674 ms SF11/125)
--   Max product check: 12 beaconCells * 82 toa24_10ms = 984 <= 1023 (zero 11 Int overflow!).

abstract sig Bool {}
one sig True, False extends Bool {}

abstract sig Region {}
one sig EU868, US915, ISM2G4 extends Region {}

abstract sig SubBand {
  region       : one Region,
  minBw10k     : one Int,
  maxBw10k     : one Int,
  maxDcTenths  : one Int,
  maxPowerDbm  : one Int,
  fhssMinCh    : one Int,
  maxDwell10ms : one Int
}

one sig EU_H1_3, EU_H1_4, EU_H1_5, EU_H1_6, EU_H1_7 extends SubBand {}
one sig US_FHSS_50CH, US_FHSS_25CH, US_DTS_500K extends SubBand {}
one sig ISM_2G4_83M extends SubBand {}

fact SubBandConstants {
  EU_H1_3.region = EU868 and EU_H1_3.minBw10k = 0  and EU_H1_3.maxBw10k = 200 and EU_H1_3.maxDcTenths = 1   and EU_H1_3.maxPowerDbm = 14 and EU_H1_3.fhssMinCh = 0  and EU_H1_3.maxDwell10ms = 0
  EU_H1_4.region = EU868 and EU_H1_4.minBw10k = 0  and EU_H1_4.maxBw10k = 300 and EU_H1_4.maxDcTenths = 10  and EU_H1_4.maxPowerDbm = 14 and EU_H1_4.fhssMinCh = 0  and EU_H1_4.maxDwell10ms = 0
  EU_H1_5.region = EU868 and EU_H1_5.minBw10k = 0  and EU_H1_5.maxBw10k = 60  and EU_H1_5.maxDcTenths = 10  and EU_H1_5.maxPowerDbm = 14 and EU_H1_5.fhssMinCh = 0  and EU_H1_5.maxDwell10ms = 0
  EU_H1_6.region = EU868 and EU_H1_6.minBw10k = 0  and EU_H1_6.maxBw10k = 50  and EU_H1_6.maxDcTenths = 1   and EU_H1_6.maxPowerDbm = 14 and EU_H1_6.fhssMinCh = 0  and EU_H1_6.maxDwell10ms = 0
  EU_H1_7.region = EU868 and EU_H1_7.minBw10k = 0  and EU_H1_7.maxBw10k = 25  and EU_H1_7.maxDcTenths = 100 and EU_H1_7.maxPowerDbm = 27 and EU_H1_7.fhssMinCh = 0  and EU_H1_7.maxDwell10ms = 0

  -- US915 §15.247: 50ch FHSS (<250 kHz => <=24*10kHz, +30 dBm, 400 ms dwell = 40*10ms)
  US_FHSS_50CH.region = US915 and US_FHSS_50CH.minBw10k = 0  and US_FHSS_50CH.maxBw10k = 24  and US_FHSS_50CH.maxDcTenths = 500 and US_FHSS_50CH.maxPowerDbm = 30 and US_FHSS_50CH.fhssMinCh = 50 and US_FHSS_50CH.maxDwell10ms = 40
  -- US915 §15.247: 25ch FHSS (250..500 kHz, +24 dBm, 400 ms dwell)
  US_FHSS_25CH.region = US915 and US_FHSS_25CH.minBw10k = 25 and US_FHSS_25CH.maxBw10k = 50  and US_FHSS_25CH.maxDcTenths = 500 and US_FHSS_25CH.maxPowerDbm = 24 and US_FHSS_25CH.fhssMinCh = 25 and US_FHSS_25CH.maxDwell10ms = 40
  -- US915 §15.247: DTS (>=500 kHz, +30 dBm, no dwell cap)
  US_DTS_500K.region  = US915 and US_DTS_500K.minBw10k  = 50 and US_DTS_500K.maxBw10k  = 500 and US_DTS_500K.maxDcTenths  = 500 and US_DTS_500K.maxPowerDbm  = 30 and US_DTS_500K.fhssMinCh  = 0  and US_DTS_500K.maxDwell10ms  = 0

  -- 2.4 GHz ISM (LR1121 Extension 1 bypass, EN 300 328 / FCC §15.247 DTS, +20 dBm EIRP)
  ISM_2G4_83M.region  = ISM2G4 and ISM_2G4_83M.minBw10k = 20 and ISM_2G4_83M.maxBw10k = 1000 and ISM_2G4_83M.maxDcTenths = 1000 and ISM_2G4_83M.maxPowerDbm = 20 and ISM_2G4_83M.fhssMinCh = 0 and ISM_2G4_83M.maxDwell10ms = 0
}

abstract sig PhyProfile {
  bw10k       : one Int,
  toa237_10ms : one Int,
  toa24_10ms  : one Int,
  requires2G4 : one Bool
}

one sig ShortTurbo, ShortFast, EuDefFast, Sf8_250, MediumFast, LongFast, Sf11_125 extends PhyProfile {}
one sig Fsk50k, Fsk300k, Lora2G4 extends PhyProfile {}

fact PhyProfiles {
  ShortTurbo.bw10k = 50 and ShortTurbo.toa237_10ms = 9   and ShortTurbo.toa24_10ms = 2  and ShortTurbo.requires2G4 = False
  ShortFast.bw10k  = 25 and ShortFast.toa237_10ms  = 19  and ShortFast.toa24_10ms  = 3  and ShortFast.requires2G4  = False
  EuDefFast.bw10k  = 13 and EuDefFast.toa237_10ms  = 37  and EuDefFast.toa24_10ms  = 6  and EuDefFast.requires2G4  = False
  Sf8_250.bw10k    = 25 and Sf8_250.toa237_10ms    = 33  and Sf8_250.toa24_10ms    = 6  and Sf8_250.requires2G4    = False
  MediumFast.bw10k = 25 and MediumFast.toa237_10ms = 58  and MediumFast.toa24_10ms = 10 and MediumFast.requires2G4 = False
  LongFast.bw10k   = 25 and LongFast.toa237_10ms   = 197 and LongFast.toa24_10ms   = 37 and LongFast.requires2G4   = False
  Sf11_125.bw10k   = 13 and Sf11_125.toa237_10ms   = 467 and Sf11_125.toa24_10ms   = 82 and Sf11_125.requires2G4   = False

  -- Extension 1 high-speed FSK and 2.4 GHz LR1121 profiles
  Fsk50k.bw10k     = 10 and Fsk50k.toa237_10ms     = 4   and Fsk50k.toa24_10ms     = 1  and Fsk50k.requires2G4     = False
  Fsk300k.bw10k    = 50 and Fsk300k.toa237_10ms    = 1   and Fsk300k.toa24_10ms    = 1  and Fsk300k.requires2G4    = False
  Lora2G4.bw10k    = 81 and Lora2G4.toa237_10ms    = 6   and Lora2G4.toa24_10ms    = 1  and Lora2G4.requires2G4    = True
}

sig ChannelPlan {
  subband     : one SubBand,
  phy         : one PhyProfile,
  txPowerDbm  : one Int,
  hopChannels : one Int,
  beaconCells : one Int
}

pred LegalChannelPlan[cp: ChannelPlan] {
  (cp.phy.requires2G4 = True) iff (cp.subband.region = ISM2G4)

  cp.phy.bw10k >= cp.subband.minBw10k
  cp.phy.bw10k <= cp.subband.maxBw10k
  cp.txPowerDbm >= 0 and cp.txPowerDbm <= cp.subband.maxPowerDbm

  cp.subband.fhssMinCh > 0 implies (
    cp.hopChannels >= cp.subband.fhssMinCh and
    cp.phy.toa237_10ms <= cp.subband.maxDwell10ms
  )

  -- EU868 0.1% sub-bands (3600 ms/hr = 360*10ms) forbid 4674 ms single-packet burst
  (cp.subband = EU_H1_3 or cp.subband = EU_H1_6) implies cp.phy.toa237_10ms <= 360

  -- Pre-scaled <= 0.5% mesh-wide beacon airtime budget (@ 60 s: <= 300 ms/min = 30 * 10 ms)
  cp.beaconCells >= 1 and cp.beaconCells <= 12
  mul[cp.beaconCells, cp.phy.toa24_10ms] <= 30
}

-- ASSERTION 5: ShortTurbo (500 kHz) can NEVER be placed in EU868 h1.7 (250 kHz wide)
assert Eu868H17RejectsShortTurbo {
  no cp: ChannelPlan |
    LegalChannelPlan[cp] and cp.subband = EU_H1_7 and cp.phy = ShortTurbo
}
check Eu868H17RejectsShortTurbo for 1 ChannelPlan, 11 Int

-- ASSERTION 6: LongFast (SF11/250, 1968 ms) is illegal on US915 DTS, 25-ch FHSS, AND 50-ch FHSS
assert Us915RejectsSingleChLongFast {
  no cp: ChannelPlan |
    LegalChannelPlan[cp] and
    cp.subband in (US_FHSS_50CH + US_FHSS_25CH + US_DTS_500K) and
    cp.phy = LongFast
}
check Us915RejectsSingleChLongFast for 1 ChannelPlan, 11 Int

-- ASSERTION 7: EU868 h1.3 and h1.6 (0.1% DC = 3.6 s/hr) reject 237 B SF11/125 (4.67 s)
assert Eu868TightSubBandsRejectSf11_125 {
  no cp: ChannelPlan |
    LegalChannelPlan[cp] and
    cp.subband in (EU_H1_3 + EU_H1_6) and
    cp.phy = Sf11_125
}
check Eu868TightSubBandsRejectSf11_125 for 1 ChannelPlan, 11 Int

-- ASSERTION 8: FSK 300 kbps (500 kHz OBW) is rejected in EU868 h1.7 (250 kHz wide)
assert Fsk300kRejectedInEuH17 {
  no cp: ChannelPlan |
    LegalChannelPlan[cp] and
    cp.subband = EU_H1_7 and
    cp.phy = Fsk300k
}
check Fsk300kRejectedInEuH17 for 1 ChannelPlan, 11 Int

-- Non-Vacuity Witness 2: EU868 h1.7 legal ShortFast (SF7/250, 10% DC, +27 dBm ERP)
pred witness_eu868_h17_shortfast {
  some cp: ChannelPlan |
    LegalChannelPlan[cp] and
    cp.subband = EU_H1_7 and
    cp.phy = ShortFast and
    cp.txPowerDbm = 27 and
    cp.beaconCells = 10
}
run witness_eu868_h17_shortfast for 1 ChannelPlan, 11 Int

-- Non-Vacuity Witness 3: US915 compliant plans across all three §15.247 regimes
pred witness_us915_compliant_pair {
  some cp1, cp2, cp3: ChannelPlan |
    LegalChannelPlan[cp1] and cp1.subband = US_DTS_500K  and cp1.phy = ShortTurbo and cp1.txPowerDbm = 30 and cp1.beaconCells = 12 and
    LegalChannelPlan[cp2] and cp2.subband = US_FHSS_25CH and cp2.phy = ShortFast  and cp2.hopChannels = 25 and cp2.txPowerDbm = 24 and cp2.beaconCells = 10 and
    LegalChannelPlan[cp3] and cp3.subband = US_FHSS_50CH and cp3.phy = EuDefFast  and cp3.hopChannels = 50 and cp3.txPowerDbm = 30 and cp3.beaconCells = 5
}
run witness_us915_compliant_pair for 3 ChannelPlan, 11 Int

-- Non-Vacuity Witness 4: Extension 1 FSK 50k in EU h1.7, FSK 300k in US DTS, and 2.4 GHz LR1121 bypass
pred witness_ext1_fsk_and_2g4 {
  some cp1, cp2, cp3: ChannelPlan |
    LegalChannelPlan[cp1] and cp1.subband = EU_H1_7     and cp1.phy = Fsk50k  and cp1.txPowerDbm = 27 and cp1.beaconCells = 12 and
    LegalChannelPlan[cp2] and cp2.subband = US_DTS_500K and cp2.phy = Fsk300k and cp2.txPowerDbm = 30 and cp2.beaconCells = 12 and
    LegalChannelPlan[cp3] and cp3.subband = ISM_2G4_83M and cp3.phy = Lora2G4 and cp3.txPowerDbm = 20 and cp3.beaconCells = 12
}
run witness_ext1_fsk_and_2g4 for 3 ChannelPlan, 11 Int

-- ASSERTION 9: EU868 h1.5 discovery (1% DC, +14 dBm ERP) rejects +27 dBm ERP or > 500 kHz BW
assert Eu868H15DiscoveryRejectsHighErpAndWideBw {
  no cp: ChannelPlan |
    LegalChannelPlan[cp] and
    cp.subband = EU_H1_5 and
    (cp.txPowerDbm >= 27 or cp.phy.bw10k > 60 or cp.phy.requires2G4 = True)
}
check Eu868H15DiscoveryRejectsHighErpAndWideBw for 1 ChannelPlan, 11 Int

-- Non-Vacuity Witness 5: Valid EU868 discovery (h1.5 <= 14 dBm) + working (h1.7 <= 27 dBm) split
pred witness_eu868_discovery_and_working_split {
  some cpDisc, cpWork: ChannelPlan |
    LegalChannelPlan[cpDisc] and cpDisc.subband = EU_H1_5 and cpDisc.phy = EuDefFast and cpDisc.txPowerDbm <= 14 and cpDisc.beaconCells = 5 and
    LegalChannelPlan[cpWork] and cpWork.subband = EU_H1_7 and cpWork.phy = ShortFast and cpWork.txPowerDbm <= 27 and cpWork.beaconCells = 10
}
run witness_eu868_discovery_and_working_split for 2 ChannelPlan, 11 Int
