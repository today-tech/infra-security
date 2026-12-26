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

package infra.security.kerberos.web;

import org.junit.jupiter.api.Test;

import infra.http.HttpStatus;
import infra.security.kerberos.web.authentication.SpnegoEntryPoint;
import infra.web.ServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Test class for {@link SpnegoEntryPoint}
 *
 * @author Mike Wiesner
 * @author Janne Valkealahti
 * @author Andre Schaefer, Namics AG
 */
public class SpnegoEntryPointTests {

  private final SpnegoEntryPoint entryPoint = new SpnegoEntryPoint();

  @Test
  public void testEntryPointOk() throws Exception {
    ServerHttpExchange request = mock(ServerHttpExchange.class);

    this.entryPoint.commence(request, null);

    verify(request).addHeader("WWW-Authenticate", "Negotiate");
    verify(request).setStatus(HttpStatus.UNAUTHORIZED);
  }

  @Test
  public void testEntryPointForwardAbsolute() throws Exception {
    assertThatIllegalArgumentException().isThrownBy(() -> new SpnegoEntryPoint("http://test/login"));
  }

}
