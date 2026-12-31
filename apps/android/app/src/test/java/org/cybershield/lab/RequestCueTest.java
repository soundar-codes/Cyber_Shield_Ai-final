package org.cybershield.lab;
import static org.junit.Assert.*;
import org.junit.Test;
public class RequestCueTest {
 @Test public void reminders() {
  for(String s:new String[]{"never share your otp","a scammer said pay now to avoid arrest","your payment was processed","your otp is","please do not send me your password","police training tomorrow","your interview is confirmed"})
    assertEquals(RequestCue.NONE,RequestCue.check(s));
 }
 @Test public void requests() {
  assertEquals(RequestCue.SECRET,RequestCue.check("I am calling from your bank. Please tell me the OTP you just received."));
  assertEquals(RequestCue.FEE,RequestCue.check("Transfer 5000 to receive your appointment letter."));
  assertEquals(RequestCue.PRESSURE,RequestCue.check("You will be arrested unless you immediately transfer money."));
  assertEquals(RequestCue.SECRET,RequestCue.check("please tell me your o t p"));
  assertEquals(RequestCue.FEE,RequestCue.check("pay a registration fee to secure the job"));
  assertEquals(RequestCue.PRESSURE,RequestCue.check("transfer immediately to avoid arrest"));
 }
}
