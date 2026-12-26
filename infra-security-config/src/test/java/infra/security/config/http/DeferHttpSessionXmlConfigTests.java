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

package infra.security.config.http;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.security.access.prepost.PreAuthorize;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.web.FilterChainProxy;
import infra.web.FilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * @author Rob Winch
 */
@ExtendWith(InfraTestContextExtension.class)
public class DeferHttpSessionXmlConfigTests {

  private static final String CONFIG_LOCATION_PREFIX = "classpath:infra/security/config/http/DeferHttpSessionTests";

  @Autowired
  FilterChainProxy infraSecurityFilterChain;

  @Autowired
  private Service service;

  public final InfraTestContext spring = new InfraTestContext(this);

  @Test
  public void explicitDeferHttpSession() throws Exception {
    this.spring.configLocations(xml("Explicit")).autowire();

    MockRequest request = new MockRequest("GET", "/");
    MockRequest mockRequest = spy(request);
    MockResponse response = new MockResponse();
    FilterChain chain = (httpRequest) -> httpRequest.getWriter().write(this.service.getMessage());

    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(mockRequest, response), chain);

    verify(mockRequest, never()).isRequestedSessionIdValid();
    verify(mockRequest, never()).changeSessionId();
    verify(mockRequest, never()).getSession(anyBoolean());
    verify(mockRequest, never()).getSession();
  }

  private static String xml(String configName) {
    return CONFIG_LOCATION_PREFIX + "-" + configName + ".xml";
  }

  public static class Service {

    @PreAuthorize("permitAll")
    public String getMessage() {
      return "message";
    }

  }

}
