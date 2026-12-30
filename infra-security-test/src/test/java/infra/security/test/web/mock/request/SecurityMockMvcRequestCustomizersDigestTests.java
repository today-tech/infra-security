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

package infra.security.test.web.mock.request;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.userdetails.User;
import infra.security.web.authentication.www.DigestAuthenticationEntryPoint;
import infra.security.web.authentication.www.DigestAuthenticationFilter;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;

import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.digest;
import static org.assertj.core.api.Assertions.assertThat;

public class SecurityMockMvcRequestCustomizersDigestTests {

  private DigestAuthenticationFilter filter;

  private MockRequest request;

  private MockServerHttpExchange exchange;

  private String username;

  private String password;

  private DigestAuthenticationEntryPoint entryPoint;

  @BeforeEach
  public void setup() {
    this.password = "password";
    this.request = new MockRequest("GET", "/");
    this.exchange = new MockServerHttpExchange(this.request);
    this.entryPoint = new DigestAuthenticationEntryPoint();
    this.entryPoint.setKey("key");
    this.entryPoint.setRealmName("INFRA Security");
    this.filter = new DigestAuthenticationFilter();
    this.filter.setUserDetailsService(
            (username) -> new User(username, this.password, AuthorityUtils.createAuthorityList("ROLE_USER")));
    this.filter.setAuthenticationEntryPoint(this.entryPoint);
    this.filter.afterPropertiesSet();
  }

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void digestWithFilter() throws Exception {
    digest().customize(this.request, this.exchange);
    assertThat(extractUser()).isEqualTo("user");
  }

  @Test
  public void digestWithFilterCustomUsername() throws Exception {
    String username = "admin";
    digest(username).customize(this.request, this.exchange);
    assertThat(extractUser()).isEqualTo(username);
  }

  @Test
  public void digestWithFilterCustomPassword() throws Exception {
    String username = "custom";
    this.password = "secret";
    digest(username).password(this.password).customize(this.request, this.exchange);
    assertThat(extractUser()).isEqualTo(username);
  }

  @Test
  public void digestWithFilterCustomRealm() throws Exception {
    String username = "admin";
    this.entryPoint.setRealmName("Custom");
    digest(username).realm(this.entryPoint.getRealmName()).customize(this.request, this.exchange);
    assertThat(extractUser()).isEqualTo(username);
  }

  @Test
  public void digestWithFilterFails() throws Exception {
    String username = "admin";
    digest(username).realm("Invalid").customize(this.request, this.exchange);
    assertThat(extractUser()).isNull();
  }

  private String extractUser() throws Exception {
    this.filter.doFilter(this.exchange, context -> {
      Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
      this.username = (authentication != null) ? authentication.getName() : null;
    });
    return this.username;
  }

}
