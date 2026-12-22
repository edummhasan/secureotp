package bd.secureotp.mockbank;

import java.util.ArrayList;
import java.util.List;
import java.util.function.BiPredicate;

import bd.secureotp.platform.PlatformApi;

/**
 * SecureOTP in USSD, word for word as in the finalized v0.5.1 (JOURNEYS.md R1 and R2).
 *
 * R1: the bank's own USSD service gets one more item, "7 Enable SecureOTP". The customer has signed in there with the bank's own USSD
 * PIN, so the bank knows the account. R2: a shared short code for banks without a USSD menu. It asks for the bank and hands over; that
 * bank checks its own USSD PIN and goes on as in R1.
 *
 * The session ends with the setup code; the SIM's screen opens by itself. Nobody types a phone number, an account number or the
 * SecureOTP PIN here.
 */
public final class UssdMenu {
    public enum Language { EN, BN }

    /** One USSD session of one phone. Press keys until {@link #ended()}. */
    public final class Session {
        private final String msisdn;
        private final Language lang;
        private Step step;
        private String screen;
        private Bank bank;
        private List<String> accounts;

        private Session(String msisdn, Language lang) {
            this.msisdn = msisdn;
            this.lang = lang;
            if (shared) {
                step = Step.CHOOSE_BANK;
                StringBuilder items = new StringBuilder();
                for (int i = 0; i < banks.size(); i++) items.append('\n').append(digits(String.valueOf(i + 1))).append(' ').append(banks.get(i).bank().name);
                screen = text("SecureOTP\nChoose your bank or wallet:", "SecureOTP\nআপনার ব্যাংক বা ওয়ালেট বেছে নিন:") + items;
            } else {
                bank = banks.get(0);
                step = Step.MENU;
                screen = bank.bank().name + text("\n1 Balance\n2 Send money\n3 Mobile recharge\n7 Enable SecureOTP\n0 Exit",
                        "\n১ ব্যালান্স\n২ টাকা পাঠান\n৩ মোবাইল রিচার্জ\n৭ SecureOTP চালু করুন\n০ বের হন");
            }
        }

        public String screen() {
            return screen;
        }

        public boolean ended() {
            return step == Step.END;
        }

        /** What the customer sends back. Returns the next screen. */
        public String press(String keys) {
            switch (step) {
                case CHOOSE_BANK -> {
                    int i = choice(keys, banks.size());
                    if (i < 0) return end(cancelled());
                    bank = banks.get(i);
                    step = Step.BANK_PIN;
                    String n = bank.bank().name;
                    screen = n + text(": enter your " + n + " USSD PIN to continue", ": চালিয়ে যেতে আপনার " + n + " USSD পিন দিন");
                }
                case BANK_PIN -> {
                    if (!bank.ussdPin().test(msisdn, keys)) return end(cancelled());
                    return chooseAccount();
                }
                case MENU -> {
                    if (!"7".equals(keys)) return end("");              // the bank's other items are not part of this
                    return chooseAccount();
                }
                case CHOOSE_ACCOUNT -> {
                    int i = choice(keys, accounts.size());
                    return i < 0 ? end(cancelled()) : enable(accounts.get(i));
                }
                case CONFIRM -> {
                    return "1".equals(keys) ? enable(accounts.get(0)) : end(cancelled());
                }
                default -> throw new IllegalStateException("the session has ended");
            }
            return screen;
        }

        private String chooseAccount() {
            accounts = bank.bank().accountsOf(msisdn);
            if (accounts.isEmpty()) return end(cancelled());
            if (accounts.size() == 1) {
                String n = bank.bank().name, last4 = digits(last4(accounts.get(0)));
                step = Step.CONFIRM;
                return screen = text("SecureOTP will show " + n + " codes for account ending " + last4 + " privately on this phone.\n1 Continue\n2 Cancel",
                        n + "-এর অ্যাকাউন্ট শেষ " + last4 + "-এর কোড এই ফোনে গোপনে দেখাবে SecureOTP।\n১ চালিয়ে যান\n২ বাতিল");
            }
            StringBuilder b = new StringBuilder(text("Enable SecureOTP for:", "SecureOTP চালু করুন:"));
            for (int i = 0; i < accounts.size(); i++) {
                b.append('\n').append(digits(String.valueOf(i + 1))).append(text(" Account ending ", " অ্যাকাউন্ট শেষ ")).append(digits(last4(accounts.get(i))));
            }
            step = Step.CHOOSE_ACCOUNT;                                  // choosing is the consent: no extra question
            return screen = b.toString();
        }

        private String enable(String account) {
            byte[] inUse = bank.bank().simInUse(account);
            if (inUse != null && java.util.Arrays.equals(inUse, platform.currentSim(msisdn))) {
                return end(text("SecureOTP is already on for account ending " + last4(account) + ".",
                        "অ্যাকাউন্ট শেষ " + digits(last4(account)) + "-এর জন্য SecureOTP আগে থেকেই চালু।"));
            }
            String code;
            try {
                code = bank.bank().enableSecureOtp(account);
            } catch (IllegalStateException tooMany) {
                return end(cancelled());
            }
            String grouped = code.substring(0, 3) + " " + code.substring(3);      // Latin digits, as the SIM takes them
            return end(text("Your setup code: " + grouped + "\nA SecureOTP screen opens now. Enter this code there. It is not your PIN.",
                    "আপনার সেটআপ কোড: " + grouped + "\nএখনই SecureOTP স্ক্রিন খুলবে। কোডটি সেখানে দিন। এটি আপনার পিন নয়।"));
        }

        private String cancelled() {
            return text("Cancelled. Nothing was changed.", "বাতিল করা হয়েছে। কিছু বদলানো হয়নি।");
        }

        private String end(String last) {
            step = Step.END;
            return screen = last;
        }

        private String text(String en, String bn) {
            return lang == Language.BN ? bn : en;
        }

        private String digits(String s) {
            if (lang == Language.EN) return s;
            StringBuilder b = new StringBuilder();
            for (char c : s.toCharArray()) b.append(c >= '0' && c <= '9' ? (char) ('\u09E6' + (c - '0')) : c);
            return b.toString();
        }
    }

    private enum Step { CHOOSE_BANK, BANK_PIN, MENU, CHOOSE_ACCOUNT, CONFIRM, END }

    /** @param ussdPin the bank's own check of its USSD PIN: number and PIN. It counts wrong tries itself. */
    public record Bank(DemoBank bank, BiPredicate<String, String> ussdPin) {}

    private final PlatformApi platform;
    private final List<Bank> banks;
    private final boolean shared;

    private UssdMenu(PlatformApi platform, List<Bank> banks, boolean shared) {
        this.platform = platform;
        this.banks = new ArrayList<>(banks);
        this.shared = shared;
    }

    /** R1: one bank's own USSD service. Its sign-in comes before this menu. */
    public static UssdMenu ofBank(PlatformApi platform, DemoBank bank) {
        return new UssdMenu(platform, List.of(new Bank(bank, (m, p) -> true)), false);
    }

    /** R2: the shared short code, for these banks. */
    public static UssdMenu shared(PlatformApi platform, List<Bank> banks) {
        if (banks.isEmpty() || banks.size() > 9) throw new IllegalArgumentException("1 to 9 banks fit on one screen");
        return new UssdMenu(platform, banks, true);
    }

    /** The customer dials. The operator's USSD gateway says from which number. */
    public Session dial(String msisdn, Language lang) {
        return new Session(msisdn, lang);
    }

    private static int choice(String keys, int n) {
        return keys != null && keys.matches("[1-9]") && Integer.parseInt(keys) <= n ? Integer.parseInt(keys) - 1 : -1;
    }

    private static String last4(String account) {
        return account.substring(account.length() - 4);
    }
}
