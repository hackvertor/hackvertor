package burp.hv;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class MultiEncoderPayloadProviderTest {

    @AfterEach
    void tearDown() {
        MultiEncoderPayloadProvider.setPayloadsForTest(List.of());
    }

    @Test
    void generatorYieldsEachPayloadInOrderThenEnds() {
        MultiEncoderPayloadProvider.Generator generator = new MultiEncoderPayloadProvider.Generator(
                List.of("<@base64>foo</@base64>", "<@urlencode>foo</@urlencode>"));
        assertEquals("<@base64>foo</@base64>", generator.next());
        assertEquals("<@urlencode>foo</@urlencode>", generator.next());
        assertNull(generator.next());
        assertNull(generator.next());
    }

    @Test
    void emptyPayloadListEndsImmediately() {
        MultiEncoderPayloadProvider.Generator generator = new MultiEncoderPayloadProvider.Generator(List.of());
        assertNull(generator.next());
    }

    @Test
    void generatorSnapshotIsUnaffectedByLaterUpdates() {
        MultiEncoderPayloadProvider provider = new MultiEncoderPayloadProvider();
        MultiEncoderPayloadProvider.setPayloadsForTest(List.of("a", "b"));
        MultiEncoderPayloadProvider.Generator generator =
                (MultiEncoderPayloadProvider.Generator) provider.providePayloadGenerator(null);

        MultiEncoderPayloadProvider.setPayloadsForTest(List.of("x"));

        assertEquals("a", generator.next());
        assertEquals("b", generator.next());
        assertNull(generator.next());
        assertEquals(List.of("x"), MultiEncoderPayloadProvider.getPayloads());
    }

    @Test
    void displayNameIsStable() {
        assertEquals("Hackvertor Multi Encoder", new MultiEncoderPayloadProvider().displayName());
    }
}
