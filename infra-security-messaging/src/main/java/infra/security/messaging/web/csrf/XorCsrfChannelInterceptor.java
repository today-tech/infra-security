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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.messaging.web.csrf;

import org.jspecify.annotations.Nullable;
import infra.messaging.Message;
import infra.messaging.MessageChannel;
import infra.messaging.simp.SimpMessageHeaderAccessor;
import infra.messaging.simp.SimpMessageType;
import infra.messaging.support.ChannelInterceptor;
import infra.security.web.csrf.CsrfToken;
import infra.security.web.csrf.InvalidCsrfTokenException;
import infra.security.web.csrf.MissingCsrfTokenException;

import java.security.MessageDigest;
import java.util.Map;

import infra.security.crypto.codec.Utf8;
import infra.security.messaging.util.matcher.MessageMatcher;
import infra.security.messaging.util.matcher.SimpMessageTypeMatcher;
import infra.security.web.csrf.XorCsrfTokenRequestAttributeHandler;

/**
 * {@link ChannelInterceptor} that validates a CSRF token masked by the
 * {@link XorCsrfTokenRequestAttributeHandler} in
 * the header of any {@link SimpMessageType#CONNECT} message.
 *
 * @author Steve Riesenberg
 */
public final class XorCsrfChannelInterceptor implements ChannelInterceptor {

  private final MessageMatcher<Object> matcher = new SimpMessageTypeMatcher(SimpMessageType.CONNECT);

  @Override
  public Message<?> preSend(Message<?> message, MessageChannel channel) {
    if (!this.matcher.matches(message)) {
      return message;
    }
    Map<String, Object> sessionAttributes = SimpMessageHeaderAccessor.getSessionAttributes(message.getHeaders());
    CsrfToken expectedToken = (sessionAttributes != null)
            ? (CsrfToken) sessionAttributes.get(CsrfToken.class.getName()) : null;
    if (expectedToken == null) {
      throw new MissingCsrfTokenException(null);
    }
    String actualToken = SimpMessageHeaderAccessor.wrap(message)
            .getFirstNativeHeader(expectedToken.getHeaderName());
    String actualTokenValue = XorCsrfTokenUtils.getTokenValue(actualToken, expectedToken.getToken());
    boolean csrfCheckPassed = equalsConstantTime(expectedToken.getToken(), actualTokenValue);
    if (!csrfCheckPassed) {
      throw new InvalidCsrfTokenException(expectedToken, actualToken);
    }
    return message;
  }

  /**
   * Constant time comparison to prevent against timing attacks.
   *
   * @param expected the expected CSRF token
   * @param actual the submitted CSRF token
   * @return whether the tokens match
   */
  private static boolean equalsConstantTime(String expected, @Nullable String actual) {
    if (expected == actual) {
      return true;
    }
    if (expected == null || actual == null) {
      return false;
    }
    // Encode after ensure that the string is not null
    byte[] expectedBytes = Utf8.encode(expected);
    byte[] actualBytes = Utf8.encode(actual);
    return MessageDigest.isEqual(expectedBytes, actualBytes);
  }

}
