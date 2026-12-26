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

package infra.security.test.web.servlet.request;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.List;

import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.GrantedAuthority;
import infra.security.core.context.SecurityContext;
import infra.security.test.context.TestSecurityContextHolder;
import infra.security.test.web.support.WebTestUtils;
import infra.security.web.context.SecurityContextRepository;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.user;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
public class SecurityMockMvcRequestCustomizersUserTests {

  @Captor
  private ArgumentCaptor<SecurityContext> contextCaptor;

  @Mock
  private SecurityContextRepository repository;

  private MockRequest request;

  @Mock
  private GrantedAuthority authority1;

  @Mock
  private GrantedAuthority authority2;

  @Mock
  private MockedStatic<WebTestUtils> webTestUtils;

  @BeforeEach
  public void setup() {
    this.request = new MockRequest();
    this.webTestUtils.when(() -> WebTestUtils.getSecurityContextRepository(new MockServerHttpExchange(request)))
            .thenReturn(this.repository);
  }

  @AfterEach
  public void cleanup() {
    TestSecurityContextHolder.clearContext();
  }

  @Test
  public void userWithDefaults() {
    String username = "userabc";
    user(username).postProcessRequest(this.request);
    verify(this.repository).saveContext(this.contextCaptor.capture(), eq(new MockServerHttpExchange(request)));
    SecurityContext context = this.contextCaptor.getValue();
    assertThat(context.getAuthentication()).isInstanceOf(UsernamePasswordAuthenticationToken.class);
    assertThat(context.getAuthentication().getName()).isEqualTo(username);
    assertThat(context.getAuthentication().getCredentials()).isEqualTo("password");
    assertThat(context.getAuthentication().getAuthorities()).extracting("authority").containsOnly("ROLE_USER");
  }

  @Test
  public void userWithCustom() {
    String username = "customuser";
    user(username).roles("CUSTOM", "ADMIN").password("newpass").postProcessRequest(this.request);
    verify(this.repository).saveContext(this.contextCaptor.capture(), eq(new MockServerHttpExchange(request)));
    SecurityContext context = this.contextCaptor.getValue();
    assertThat(context.getAuthentication()).isInstanceOf(UsernamePasswordAuthenticationToken.class);
    assertThat(context.getAuthentication().getName()).isEqualTo(username);
    assertThat(context.getAuthentication().getCredentials()).isEqualTo("newpass");
    assertThat(context.getAuthentication().getAuthorities()).extracting("authority")
            .containsOnly("ROLE_CUSTOM", "ROLE_ADMIN");
  }

  @Test
  public void userCustomAuthoritiesVarargs() {
    String username = "customuser";
    user(username).authorities(this.authority1, this.authority2).postProcessRequest(this.request);
    verify(this.repository).saveContext(this.contextCaptor.capture(), eq(new MockServerHttpExchange(request)));
    SecurityContext context = this.contextCaptor.getValue();
    assertThat((List<GrantedAuthority>) context.getAuthentication().getAuthorities()).containsOnly(this.authority1,
            this.authority2);
  }

  @Test
  public void userRolesWithRolePrefixErrors() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> user("user").roles("ROLE_INVALID").customize(new MockServerHttpExchange(request)));
  }

  @Test
  public void userCustomAuthoritiesList() {
    String username = "customuser";
    MockServerHttpExchange httpContext = new MockServerHttpExchange(request);
    user(username).authorities(Arrays.asList(this.authority1, this.authority2)).customize(this.request, httpContext);
    verify(this.repository).saveContext(this.contextCaptor.capture(), eq(httpContext));
    SecurityContext context = this.contextCaptor.getValue();
    assertThat((List<GrantedAuthority>) context.getAuthentication().getAuthorities()).containsOnly(this.authority1, this.authority2);
  }

}
