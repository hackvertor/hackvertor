package burp.hv;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
import burp.api.montoya.intruder.AttackConfiguration;
import burp.api.montoya.intruder.GeneratedPayload;
import burp.api.montoya.intruder.IntruderInsertionPoint;
import burp.api.montoya.intruder.PayloadGenerator;
import burp.api.montoya.intruder.PayloadGeneratorProvider;

import java.util.List;

public class MultiEncoderPayloadProvider implements PayloadGeneratorProvider {
    public static final String DISPLAY_NAME = "Hackvertor Multi Encoder";

    private static volatile List<String> payloads = List.of();
    private static Registration registration;

    public static synchronized void setPayloads(MontoyaApi api, List<String> newPayloads) {
        payloads = List.copyOf(newPayloads);
        if (registration == null || !registration.isRegistered()) {
            registration = api.intruder().registerPayloadGeneratorProvider(new MultiEncoderPayloadProvider());
        }
    }

    static void setPayloadsForTest(List<String> newPayloads) {
        payloads = List.copyOf(newPayloads);
    }

    public static List<String> getPayloads() {
        return payloads;
    }

    @Override
    public String displayName() {
        return DISPLAY_NAME;
    }

    @Override
    public PayloadGenerator providePayloadGenerator(AttackConfiguration attackConfiguration) {
        return new Generator(payloads);
    }

    static class Generator implements PayloadGenerator {
        private final List<String> snapshot;
        private int index = 0;

        Generator(List<String> snapshot) {
            this.snapshot = snapshot;
        }

        String next() {
            if (index >= snapshot.size()) {
                return null;
            }
            return snapshot.get(index++);
        }

        @Override
        public GeneratedPayload generatePayloadFor(IntruderInsertionPoint insertionPoint) {
            String payload = next();
            if (payload == null) {
                return GeneratedPayload.end();
            }
            return GeneratedPayload.payload(payload);
        }
    }
}
