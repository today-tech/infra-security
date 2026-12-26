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

package infra.security.authentication.event;

import org.junit.jupiter.api.Test;

import infra.security.authentication.LockedException;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;

/**
 * Tests {@link LoggerListener}.
 *
 * @author Ben Alex
 */
public class LoggerListenerTests {

  private Authentication getAuthentication() {
    UsernamePasswordAuthenticationToken authentication = UsernamePasswordAuthenticationToken
            .unauthenticated("Principal", "Credentials");
    authentication.setDetails("127.0.0.1");
    return authentication;
  }

  @Test
  public void testLogsEvents() {
    AuthenticationFailureDisabledEvent event = new AuthenticationFailureDisabledEvent(getAuthentication(),
            new LockedException("TEST"));
    LoggerListener listener = new LoggerListener();
    listener.onApplicationEvent(event);
  }

}
