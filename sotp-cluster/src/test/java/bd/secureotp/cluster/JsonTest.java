package bd.secureotp.cluster;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class JsonTest {
    @Test
    void roundTrip() {
        String text = "{\"a\":1,\"b\":-2.5,\"c\":\"x\\\"y\\u00e9\\n\",\"d\":[true,false,null],\"e\":{}}";
        Map<String, Object> m = Json.parseObject(text);
        assertEquals(1L, m.get("a"));
        assertEquals(-2.5, m.get("b"));
        assertEquals("x\"yé\n", m.get("c"));
        assertEquals(java.util.Arrays.asList(true, false, null), m.get("d"));
        assertEquals(Map.of(), m.get("e"));
        assertEquals(m, Json.parseObject(Json.write(m)));
    }

    @Test
    void rejectsBadInput() {
        for (String bad : List.of("{", "{\"a\":}", "{\"a\":1,}", "[1 2]", "{\"a\":1}x", "\"\u0001\"", "{\"a\":1,\"a\":2}", "01x")) {
            assertThrows(IllegalArgumentException.class, () -> Json.parse(bad), bad);
        }
        assertThrows(IllegalArgumentException.class, () -> Json.parse("[".repeat(100) + "]".repeat(100)));
    }
}
