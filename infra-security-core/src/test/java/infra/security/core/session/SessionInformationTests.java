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

package infra.security.core.session;

import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests {@link SessionInformation}.
 *
 * @author Ben Alex
 */
public class SessionInformationTests {

  @Test
  public void testObject() throws Exception {
    Object principal = "Some principal object";
    String sessionId = "1234567890";
    Instant currentDate = Instant.now();
    SessionInformation info = new SessionInformation(principal, sessionId, currentDate);
    assertThat(info.getPrincipal()).isEqualTo(principal);
    assertThat(info.getSessionId()).isEqualTo(sessionId);
    assertThat(info.getLastRequest()).isEqualTo(currentDate);
    Thread.sleep(10);
    info.refreshLastRequest();
    assertThat(info.getLastRequest().isAfter(currentDate)).isTrue();
  }

}
