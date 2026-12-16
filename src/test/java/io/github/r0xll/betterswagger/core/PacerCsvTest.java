package io.github.r0xll.betterswagger.core;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PacerCsvTest {

    @Test
    void pacerSpacesStarts() {
        Pacer pacer = new Pacer(100);
        assertEquals(0, pacer.reserve(1000));
        assertEquals(100, pacer.reserve(1000), "second caller waits one interval");
        assertEquals(150, pacer.reserve(1050), "third waits for the slot at 1200");
        assertEquals(0, pacer.reserve(5000), "idle time is not banked");
        assertEquals(0, new Pacer(0).reserve(7));
        assertEquals(0, new Pacer(0).reserve(7));
    }

    @Test
    void csvQuotesAndNeutralisesFormulas() {
        assertEquals("\"GET\",\"/a\"\"b\",\"'=HYPERLINK(1)\",\"'-2+3\",\"200\",\"'@x\"\r\n",
                Csv.row(List.of("GET", "/a\"b", "=HYPERLINK(1)", "-2+3", 200, "@x")));
        assertEquals("\"-1\"", Csv.cell(-1), "numbers are not prefixed");
        assertEquals("\"\"", Csv.cell(null));
    }
}
