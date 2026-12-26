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

package infra.security.web.access.expression;

import org.junit.jupiter.api.Test;

import infra.security.core.Authentication;
import infra.security.web.access.intercept.RequestAuthorizationContext;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Tests for {@link WebSecurityExpressionRoot}.
 *
 * @author Luke Taylor
 */
public class WebSecurityExpressionRootTests {

  @Test
  public void ipAddressMatchesForEqualIpAddresses() {
    MockRequest request = new MockRequest();
    request.setRequestURI("/test");
    // IPv4
    request.setRemoteAddr("192.168.1.1");
    WebSecurityExpressionRoot root = new WebSecurityExpressionRoot(() -> mock(Authentication.class),
            new RequestAuthorizationContext(new MockServerHttpExchange(request)));
    assertThat(root.hasIpAddress("192.168.1.1")).isTrue();
    // IPv6 Address
    request.setRemoteAddr("fa:db8:85a3::8a2e:370:7334");
    assertThat(root.hasIpAddress("fa:db8:85a3::8a2e:370:7334")).isTrue();
  }

  @Test
  public void addressesInIpRangeMatch() {
    MockRequest request = new MockRequest();
    request.setRequestURI("/test");
    WebSecurityExpressionRoot root = new WebSecurityExpressionRoot(() -> mock(Authentication.class),
            new RequestAuthorizationContext(new MockServerHttpExchange(request)));
    for (int i = 0; i < 255; i++) {
      request.setRemoteAddr("192.168.1." + i);
      assertThat(root.hasIpAddress("192.168.1.0/24")).isTrue();
    }
    request.setRemoteAddr("192.168.1.127");
    // 25 = FF FF FF 80
    assertThat(root.hasIpAddress("192.168.1.0/25")).isTrue();
    // encroach on the mask
    request.setRemoteAddr("192.168.1.128");
    assertThat(root.hasIpAddress("192.168.1.0/25")).isFalse();
    request.setRemoteAddr("192.168.1.255");
    assertThat(root.hasIpAddress("192.168.1.128/25")).isTrue();
    assertThat(root.hasIpAddress("192.168.1.192/26")).isTrue();
    assertThat(root.hasIpAddress("192.168.1.224/27")).isTrue();
    assertThat(root.hasIpAddress("192.168.1.240/27")).isTrue();
    assertThat(root.hasIpAddress("192.168.1.255/32")).isTrue();
    request.setRemoteAddr("202.24.199.127");
    assertThat(root.hasIpAddress("202.24.0.0/14")).isTrue();
    request.setRemoteAddr("202.25.179.135");
    assertThat(root.hasIpAddress("202.24.0.0/14")).isTrue();
    request.setRemoteAddr("202.26.179.135");
    assertThat(root.hasIpAddress("202.24.0.0/14")).isTrue();
  }

}
