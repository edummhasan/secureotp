/**
 * A clean-room, source-compatible subset of the ETSI TS 102 241 {@code uicc.toolkit} API, written for the PC
 * simulator only. The class, method and constant names follow TS 102 241 so that the SecureOTP toolkit shell compiles
 * unchanged against this package (Maven, jCardSim) and against the official export files (ant cap, real SIM).
 * <p>
 * Behind the {@code *System} classes sits {@link bd.secureotp.uiccsim.UiccSimulator}, which plays the card OS and the
 * toolkit framework. Never put this jar into a CAP file: on a real card the vendor's framework supplies the API.
 * Constant values are inlined at compile time, so a CAP built against the real exports uses the real values.
 */
package uicc.toolkit;
