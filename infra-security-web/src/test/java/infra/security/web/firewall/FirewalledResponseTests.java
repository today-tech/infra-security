/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.web.firewall;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.http.ResponseCookie;
import infra.web.ServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * @author Luke Taylor
 * @author Eddú Meléndez
 * @author Gabriel Lavoie
 */
public class FirewalledResponseTests {

  private static final String CRLF_MESSAGE = "Invalid characters (CR/LF)";

  private ServerHttpExchange response;

  private FirewalledHttpExchange fwResponse;

  @BeforeEach
  public void setup() {
    this.response = mock(ServerHttpExchange.class);
    this.fwResponse = new FirewalledHttpExchange(this.response);
  }

  @Test
  public void sendRedirectWhenValidThenNoException() throws Exception {
    this.fwResponse.sendRedirect("/theURL");
    verify(this.response).sendRedirect("/theURL");
  }

  @Test
  public void sendRedirectWhenNullThenDelegateInvoked() throws Exception {
    this.fwResponse.sendRedirect(null);
    verify(this.response).sendRedirect(null);
  }

  @Test
  public void sendRedirectWhenHasCrlfThenThrowsException() throws Exception {
    assertThatIllegalArgumentException().isThrownBy(() -> this.fwResponse.sendRedirect("/theURL\r\nsomething"))
            .withMessageContaining(CRLF_MESSAGE);
  }

  @Test
  public void addHeaderWhenValidThenDelegateInvoked() {
    this.fwResponse.addHeader("foo", "bar");
    verify(this.response).addHeader("foo", "bar");
  }

  @Test
  public void addHeaderWhenNullValueThenDelegateInvoked() {
    this.fwResponse.addHeader("foo", null);
    verify(this.response).addHeader("foo", null);
  }

  @Test
  public void addCookieWhenValidThenDelegateInvoked() {

    ResponseCookie cookie = ResponseCookie.builder("foo", "bar")
            .domain("foobar")
            .path("/foobar")
            .build();

    this.fwResponse.addCookie(cookie);
    verify(this.response).addCookie(cookie);
  }

  @Test
  public void rejectAnyLineEndingInNameAndValue() {
    validateLineEnding("foo", "foo\rbar");
    validateLineEnding("foo", "foo\r\nbar");
    validateLineEnding("foo", "foo\nbar");
    validateLineEnding("foo\rbar", "bar");
    validateLineEnding("foo\r\nbar", "bar");
    validateLineEnding("foo\nbar", "bar");
  }

  private void validateLineEnding(String name, String value) {
    assertThatIllegalArgumentException().isThrownBy(() -> this.fwResponse.validateCrlf(name, value));
  }

}
