package org.cybershield.lab;
import static org.junit.Assert.*;
import java.io.*;
import org.junit.Test;

public class AudioConsentTest {
    @Test public void deniedBeforeFirstByte() {
        ByteArrayInputStream source=new ByteArrayInputStream(new byte[44]);
        assertThrows(IOException.class,()->AudioWindow.activeFrames(source,()->false));
        assertEquals(44,source.available());
    }
    @Test public void malformedHeaderRejected(){
        assertThrows(IOException.class,()->AudioWindow.activeFrames(new ByteArrayInputStream(new byte[44]),()->true));
    }
}
