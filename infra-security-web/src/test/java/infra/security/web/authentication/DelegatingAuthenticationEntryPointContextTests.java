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

package infra.security.web.authentication;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.annotation.Qualifier;
import infra.security.core.AuthenticationException;
import infra.security.web.AuthenticationEntryPoint;
import infra.test.annotation.DirtiesContext;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

@ExtendWith(InfraExtension.class)
@ContextConfiguration(
        locations = "classpath:infra/security/web/authentication/DelegatingAuthenticationEntryPointTest-context.xml")
class DelegatingAuthenticationEntryPointContextTests {

  @Autowired
  private DelegatingAuthenticationEntryPoint daep;

  @Autowired
  @Qualifier("firstAEP")
  private AuthenticationEntryPoint firstAEP;

  @Autowired
  @Qualifier("defaultAEP")
  private AuthenticationEntryPoint defaultAEP;

  @Test
  @DirtiesContext
  public void testFirstAEP() throws Exception {
    MockRequest request = new MockRequest();
    request.setRemoteAddr("192.168.1.10");
    request.addHeader("User-Agent", "Mozilla/5.0");
    MockServerHttpExchange context = new MockServerHttpExchange(request);
    this.daep.commence(context, null);
    verify(this.firstAEP).commence(eq(context), eq(null));
    verify(this.defaultAEP, never()).commence(any(ServerHttpExchange.class), any(AuthenticationException.class));
  }

  @Test
  @DirtiesContext
  public void testDefaultAEP() throws Exception {
    MockRequest request = new MockRequest();
    request.setRemoteAddr("192.168.1.10");
    MockServerHttpExchange context = new MockServerHttpExchange(request);
    this.daep.commence(context, null);
    verify(this.defaultAEP).commence(context, null);
    verify(this.firstAEP, never()).commence(any(ServerHttpExchange.class), any(AuthenticationException.class));
  }

}
