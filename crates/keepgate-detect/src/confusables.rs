//! Letters of other scripts that are drawn like Latin letters.
//!
//! Taken from `confusables.txt` of Unicode Technical Standard #39 (Unicode
//! Security Mechanisms), version 16.0.0, © Unicode, Inc., used under the
//! Unicode License v3. The file maps each character to a "prototype"; this
//! table keeps the rows that meet all of these:
//!
//! - the source is one letter of the Cyrillic, Greek, Coptic, Armenian or
//!   Cherokee scripts, or a non-ASCII Latin letter (dotless i, script g,
//!   the small capitals);
//! - the prototype is one ASCII letter;
//! - NFKC leaves the source alone (fullwidth forms, mathematical alphabets
//!   and the like are already folded by NFKC and need no row).
//!
//! Three changes from the standard's data, all for letters drawn as a plain
//! vertical bar. The standard's prototype for those is `l`, because it
//! folds `I` to `l` as well; here ASCII is left as it is, so the capital
//! letters among them (Cyrillic and Greek capital I, capital palochka, the
//! Latin and Coptic capital iotas) map to `I`, and the small palochka maps
//! to `l`. Other capitals whose prototype is `l` are left out.
//!
//! Sorted by code point, for binary search.

pub(crate) const LATIN_TWINS: &[(char, char)] = &[
    ('\u{0131}', 'i'), // Latin Small Letter Dotless I
    ('\u{0184}', 'b'), // Latin Capital Letter Tone Six
    ('\u{018d}', 'g'), // Latin Small Letter Turned Delta
    ('\u{0196}', 'I'), // Latin Capital Letter Iota
    ('\u{01a6}', 'R'), // Latin Letter Yr
    ('\u{01bd}', 's'), // Latin Small Letter Tone Five
    ('\u{01c0}', 'l'), // Latin Letter Dental Click
    ('\u{0251}', 'a'), // Latin Small Letter Alpha
    ('\u{0261}', 'g'), // Latin Small Letter Script G
    ('\u{0263}', 'y'), // Latin Small Letter Gamma
    ('\u{0269}', 'i'), // Latin Small Letter Iota
    ('\u{026a}', 'i'), // Latin Letter Small Capital I
    ('\u{026f}', 'w'), // Latin Small Letter Turned M
    ('\u{028b}', 'u'), // Latin Small Letter V With Hook
    ('\u{028f}', 'y'), // Latin Letter Small Capital Y
    ('\u{037f}', 'J'), // Greek Capital Letter Yot
    ('\u{0391}', 'A'), // Greek Capital Letter Alpha
    ('\u{0392}', 'B'), // Greek Capital Letter Beta
    ('\u{0395}', 'E'), // Greek Capital Letter Epsilon
    ('\u{0396}', 'Z'), // Greek Capital Letter Zeta
    ('\u{0397}', 'H'), // Greek Capital Letter Eta
    ('\u{0399}', 'I'), // Greek Capital Letter Iota
    ('\u{039a}', 'K'), // Greek Capital Letter Kappa
    ('\u{039c}', 'M'), // Greek Capital Letter Mu
    ('\u{039d}', 'N'), // Greek Capital Letter Nu
    ('\u{039f}', 'O'), // Greek Capital Letter Omicron
    ('\u{03a1}', 'P'), // Greek Capital Letter Rho
    ('\u{03a4}', 'T'), // Greek Capital Letter Tau
    ('\u{03a5}', 'Y'), // Greek Capital Letter Upsilon
    ('\u{03a7}', 'X'), // Greek Capital Letter Chi
    ('\u{03b1}', 'a'), // Greek Small Letter Alpha
    ('\u{03b3}', 'y'), // Greek Small Letter Gamma
    ('\u{03b9}', 'i'), // Greek Small Letter Iota
    ('\u{03bd}', 'v'), // Greek Small Letter Nu
    ('\u{03bf}', 'o'), // Greek Small Letter Omicron
    ('\u{03c1}', 'p'), // Greek Small Letter Rho
    ('\u{03c3}', 'o'), // Greek Small Letter Sigma
    ('\u{03c5}', 'u'), // Greek Small Letter Upsilon
    ('\u{03dc}', 'F'), // Greek Letter Digamma
    ('\u{03f3}', 'j'), // Greek Letter Yot
    ('\u{03fa}', 'M'), // Greek Capital Letter San
    ('\u{0405}', 'S'), // Cyrillic Capital Letter Dze
    ('\u{0406}', 'I'), // Cyrillic Capital Letter Byelorussian-Ukrainian I
    ('\u{0408}', 'J'), // Cyrillic Capital Letter Je
    ('\u{0410}', 'A'), // Cyrillic Capital Letter A
    ('\u{0412}', 'B'), // Cyrillic Capital Letter Ve
    ('\u{0415}', 'E'), // Cyrillic Capital Letter Ie
    ('\u{041a}', 'K'), // Cyrillic Capital Letter Ka
    ('\u{041c}', 'M'), // Cyrillic Capital Letter Em
    ('\u{041d}', 'H'), // Cyrillic Capital Letter En
    ('\u{041e}', 'O'), // Cyrillic Capital Letter O
    ('\u{0420}', 'P'), // Cyrillic Capital Letter Er
    ('\u{0421}', 'C'), // Cyrillic Capital Letter Es
    ('\u{0422}', 'T'), // Cyrillic Capital Letter Te
    ('\u{0423}', 'Y'), // Cyrillic Capital Letter U
    ('\u{0425}', 'X'), // Cyrillic Capital Letter Ha
    ('\u{042c}', 'b'), // Cyrillic Capital Letter Soft Sign
    ('\u{0430}', 'a'), // Cyrillic Small Letter A
    ('\u{0433}', 'r'), // Cyrillic Small Letter Ghe
    ('\u{0435}', 'e'), // Cyrillic Small Letter Ie
    ('\u{043e}', 'o'), // Cyrillic Small Letter O
    ('\u{0440}', 'p'), // Cyrillic Small Letter Er
    ('\u{0441}', 'c'), // Cyrillic Small Letter Es
    ('\u{0443}', 'y'), // Cyrillic Small Letter U
    ('\u{0445}', 'x'), // Cyrillic Small Letter Ha
    ('\u{0455}', 's'), // Cyrillic Small Letter Dze
    ('\u{0456}', 'i'), // Cyrillic Small Letter Byelorussian-Ukrainian I
    ('\u{0458}', 'j'), // Cyrillic Small Letter Je
    ('\u{0461}', 'w'), // Cyrillic Small Letter Omega
    ('\u{0474}', 'V'), // Cyrillic Capital Letter Izhitsa
    ('\u{0475}', 'v'), // Cyrillic Small Letter Izhitsa
    ('\u{04ae}', 'Y'), // Cyrillic Capital Letter Straight U
    ('\u{04af}', 'y'), // Cyrillic Small Letter Straight U
    ('\u{04bb}', 'h'), // Cyrillic Small Letter Shha
    ('\u{04bd}', 'e'), // Cyrillic Small Letter Abkhasian Che
    ('\u{04c0}', 'I'), // Cyrillic Letter Palochka
    ('\u{04cf}', 'l'), // Cyrillic Small Letter Palochka
    ('\u{0501}', 'd'), // Cyrillic Small Letter Komi De
    ('\u{050c}', 'G'), // Cyrillic Capital Letter Komi Sje
    ('\u{051b}', 'q'), // Cyrillic Small Letter Qa
    ('\u{051c}', 'W'), // Cyrillic Capital Letter We
    ('\u{051d}', 'w'), // Cyrillic Small Letter We
    ('\u{054d}', 'U'), // Armenian Capital Letter Seh
    ('\u{054f}', 'S'), // Armenian Capital Letter Tiwn
    ('\u{0555}', 'O'), // Armenian Capital Letter Oh
    ('\u{0561}', 'w'), // Armenian Small Letter Ayb
    ('\u{0563}', 'q'), // Armenian Small Letter Gim
    ('\u{0566}', 'q'), // Armenian Small Letter Za
    ('\u{0570}', 'h'), // Armenian Small Letter Ho
    ('\u{0578}', 'n'), // Armenian Small Letter Vo
    ('\u{057c}', 'n'), // Armenian Small Letter Ra
    ('\u{057d}', 'u'), // Armenian Small Letter Seh
    ('\u{0581}', 'g'), // Armenian Small Letter Co
    ('\u{0584}', 'f'), // Armenian Small Letter Keh
    ('\u{0585}', 'o'), // Armenian Small Letter Oh
    ('\u{13a0}', 'D'), // Cherokee Letter A
    ('\u{13a1}', 'R'), // Cherokee Letter E
    ('\u{13a2}', 'T'), // Cherokee Letter I
    ('\u{13a5}', 'i'), // Cherokee Letter V
    ('\u{13a9}', 'Y'), // Cherokee Letter Gi
    ('\u{13aa}', 'A'), // Cherokee Letter Go
    ('\u{13ab}', 'J'), // Cherokee Letter Gu
    ('\u{13ac}', 'E'), // Cherokee Letter Gv
    ('\u{13b3}', 'W'), // Cherokee Letter La
    ('\u{13b7}', 'M'), // Cherokee Letter Lu
    ('\u{13bb}', 'H'), // Cherokee Letter Mi
    ('\u{13bd}', 'Y'), // Cherokee Letter Mu
    ('\u{13c0}', 'G'), // Cherokee Letter Nah
    ('\u{13c2}', 'h'), // Cherokee Letter Ni
    ('\u{13c3}', 'Z'), // Cherokee Letter No
    ('\u{13cf}', 'b'), // Cherokee Letter Si
    ('\u{13d2}', 'R'), // Cherokee Letter Sv
    ('\u{13d4}', 'W'), // Cherokee Letter Ta
    ('\u{13d5}', 'S'), // Cherokee Letter De
    ('\u{13d9}', 'V'), // Cherokee Letter Do
    ('\u{13da}', 'S'), // Cherokee Letter Du
    ('\u{13de}', 'L'), // Cherokee Letter Tle
    ('\u{13df}', 'C'), // Cherokee Letter Tli
    ('\u{13e2}', 'P'), // Cherokee Letter Tlv
    ('\u{13e6}', 'K'), // Cherokee Letter Tso
    ('\u{13e7}', 'd'), // Cherokee Letter Tsu
    ('\u{13f3}', 'G'), // Cherokee Letter Yu
    ('\u{13f4}', 'B'), // Cherokee Letter Yv
    ('\u{1d04}', 'c'), // Latin Letter Small Capital C
    ('\u{1d0f}', 'o'), // Latin Letter Small Capital O
    ('\u{1d11}', 'o'), // Latin Small Letter Sideways O
    ('\u{1d1c}', 'u'), // Latin Letter Small Capital U
    ('\u{1d20}', 'v'), // Latin Letter Small Capital V
    ('\u{1d21}', 'w'), // Latin Letter Small Capital W
    ('\u{1d22}', 'z'), // Latin Letter Small Capital Z
    ('\u{1d26}', 'r'), // Greek Letter Small Capital Gamma
    ('\u{1d83}', 'g'), // Latin Small Letter G With Palatal Hook
    ('\u{1d8c}', 'y'), // Latin Small Letter V With Palatal Hook
    ('\u{1e9d}', 'f'), // Latin Small Letter Long S With High Stroke
    ('\u{1eff}', 'y'), // Latin Small Letter Y With Loop
    ('\u{2c85}', 'r'), // Coptic Small Letter Gamma
    ('\u{2c8e}', 'H'), // Coptic Capital Letter Hate
    ('\u{2c92}', 'I'), // Coptic Capital Letter Iauda
    ('\u{2c94}', 'K'), // Coptic Capital Letter Kapa
    ('\u{2c98}', 'M'), // Coptic Capital Letter Mi
    ('\u{2c9a}', 'N'), // Coptic Capital Letter Ni
    ('\u{2c9e}', 'O'), // Coptic Capital Letter O
    ('\u{2c9f}', 'o'), // Coptic Small Letter O
    ('\u{2ca2}', 'P'), // Coptic Capital Letter Ro
    ('\u{2ca3}', 'p'), // Coptic Small Letter Ro
    ('\u{2ca4}', 'C'), // Coptic Capital Letter Sima
    ('\u{2ca5}', 'c'), // Coptic Small Letter Sima
    ('\u{2ca6}', 'T'), // Coptic Capital Letter Tau
    ('\u{2ca8}', 'Y'), // Coptic Capital Letter Ua
    ('\u{2cac}', 'X'), // Coptic Capital Letter Khi
    ('\u{2cd0}', 'L'), // Coptic Capital Letter L-Shaped Ha
    ('\u{a647}', 'i'), // Cyrillic Small Letter Iota
    ('\u{a731}', 's'), // Latin Letter Small Capital S
    ('\u{a798}', 'F'), // Latin Capital Letter F With Stroke
    ('\u{a799}', 'f'), // Latin Small Letter F With Stroke
    ('\u{a79f}', 'u'), // Latin Small Letter Volapuk Ue
    ('\u{a7b2}', 'J'), // Latin Capital Letter J With Crossed-Tail
    ('\u{a7b3}', 'X'), // Latin Capital Letter Chi
    ('\u{a7b4}', 'B'), // Latin Capital Letter Beta
    ('\u{ab32}', 'e'), // Latin Small Letter Blackletter E
    ('\u{ab35}', 'f'), // Latin Small Letter Lenis F
    ('\u{ab3d}', 'o'), // Latin Small Letter Blackletter O
    ('\u{ab47}', 'r'), // Latin Small Letter R Without Handle
    ('\u{ab48}', 'r'), // Latin Small Letter Double R
    ('\u{ab4e}', 'u'), // Latin Small Letter U With Short Right Leg
    ('\u{ab52}', 'u'), // Latin Small Letter U With Left Hook
    ('\u{ab5a}', 'y'), // Latin Small Letter Y With Short Right Leg
    ('\u{ab75}', 'i'), // Cherokee Small Letter V
    ('\u{ab81}', 'r'), // Cherokee Small Letter Hu
    ('\u{ab83}', 'w'), // Cherokee Small Letter La
    ('\u{ab93}', 'z'), // Cherokee Small Letter No
    ('\u{aba9}', 'v'), // Cherokee Small Letter Do
    ('\u{abaa}', 's'), // Cherokee Small Letter Du
    ('\u{abaf}', 'c'), // Cherokee Small Letter Tli
];
