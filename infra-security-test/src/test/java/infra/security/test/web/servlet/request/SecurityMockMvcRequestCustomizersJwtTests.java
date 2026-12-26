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
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.List;

import infra.mock.web.DefaultMockContext;
import infra.security.config.BeanIds;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.core.context.SecurityContext;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.TestJwts;
import infra.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import infra.security.test.context.TestSecurityContextHolder;
import infra.security.test.web.support.WebTestUtils;
import infra.security.web.DefaultSecurityFilterChain;
import infra.security.web.FilterChainProxy;
import infra.security.web.context.SecurityContextHolderFilter;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.util.matcher.AnyRequestMatcher;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.jwt;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link SecurityMockMvcRequestCustomizers#jwt}
 *
 * @author Jérôme Wacongne &lt;ch4mp&#64;c4-soft.com&gt;
 * @author Josh Cummings
 */
@ExtendWith(MockitoExtension.class)
public class SecurityMockMvcRequestCustomizersJwtTests {

  @Captor
  private ArgumentCaptor<SecurityContext> contextCaptor;

  @Mock
  private SecurityContextRepository repository;

  private MockRequest request;

  @Mock
  private GrantedAuthority authority1;

  @Mock
  private GrantedAuthority authority2;

  @BeforeEach
  public void setup() {
    SecurityContextHolderFilter filter = new SecurityContextHolderFilter(this.repository);
    DefaultMockContext servletContext = new DefaultMockContext();
    servletContext.setAttribute(BeanIds.INFRA_SECURITY_FILTER_CHAIN,
            new FilterChainProxy(new DefaultSecurityFilterChain(AnyRequestMatcher.INSTANCE, filter)));
    this.request = new MockRequest(servletContext);
    WebTestUtils.setSecurityContextRepository(this.request, this.repository);
  }

  @AfterEach
  public void cleanup() {
    TestSecurityContextHolder.clearContext();
  }

  @Test
  public void jwtWhenUsingDefaultsThenProducesDefaultJwtAuthentication() {
    jwt().postProcessRequest(this.request);
    verify(this.repository).saveContext(this.contextCaptor.capture(), eq(this.request),
            any(MockResponse.class));
    SecurityContext context = this.contextCaptor.getValue();
    assertThat(context.getAuthentication()).isInstanceOf(JwtAuthenticationToken.class);
    JwtAuthenticationToken token = (JwtAuthenticationToken) context.getAuthentication();
    assertThat(token.getAuthorities()).isNotEmpty();
    assertThat(token.getToken()).isNotNull();
    assertThat(token.getToken().getSubject()).isEqualTo("user");
    assertThat(token.getToken().getHeaders()).containsEntry("alg", "none");
  }

  @Test
  public void jwtWhenProvidingBuilderConsumerThenProducesJwtAuthentication() {
    String name = new String("user");
    jwt().jwt((jwt) -> jwt.subject(name)).postProcessRequest(this.request);
    verify(this.repository).saveContext(this.contextCaptor.capture(), eq(this.request),
            any(MockResponse.class));
    SecurityContext context = this.contextCaptor.getValue();
    assertThat(context.getAuthentication()).isInstanceOf(JwtAuthenticationToken.class);
    JwtAuthenticationToken token = (JwtAuthenticationToken) context.getAuthentication();
    assertThat(token.getToken().getSubject()).isSameAs(name);
  }

  @Test
  public void jwtWhenProvidingCustomAuthoritiesThenProducesJwtAuthentication() {
    jwt().jwt((jwt) -> jwt.claim("scope", "ignored authorities"))
            .authorities(this.authority1, this.authority2)
            .postProcessRequest(this.request);
    verify(this.repository).saveContext(this.contextCaptor.capture(), eq(this.request),
            any(MockResponse.class));
    SecurityContext context = this.contextCaptor.getValue();
    assertThat((List<GrantedAuthority>) context.getAuthentication().getAuthorities()).containsOnly(this.authority1,
            this.authority2);
  }

  @Test
  public void jwtWhenProvidingScopedAuthoritiesThenProducesJwtAuthentication() {
    jwt().jwt((jwt) -> jwt.claim("scope", "scoped authorities")).postProcessRequest(this.request);
    verify(this.repository).saveContext(this.contextCaptor.capture(), eq(this.request));
    SecurityContext context = this.contextCaptor.getValue();
    assertThat((List<GrantedAuthority>) context.getAuthentication().getAuthorities())
            .containsOnly(new SimpleGrantedAuthority("SCOPE_scoped"), new SimpleGrantedAuthority("SCOPE_authorities"));
  }

  @Test
  public void jwtWhenProvidingGrantedAuthoritiesThenProducesJwtAuthentication() {
    jwt().jwt((jwt) -> jwt.claim("scope", "ignored authorities"))
            .authorities((jwt) -> Arrays.asList(this.authority1))
            .postProcessRequest(this.request);
    verify(this.repository).saveContext(this.contextCaptor.capture(), eq(this.request),
            any(MockResponse.class));
    SecurityContext context = this.contextCaptor.getValue();
    assertThat((List<GrantedAuthority>) context.getAuthentication().getAuthorities()).containsOnly(this.authority1);
  }

  @Test
  public void jwtWhenProvidingPreparedJwtThenUsesItForAuthentication() {
    Jwt originalToken = TestJwts.jwt().header("header1", "value1").subject("some_user").build();
    jwt().jwt(originalToken).postProcessRequest(this.request);
    verify(this.repository).saveContext(this.contextCaptor.capture(), eq(this.request),
            any(MockResponse.class));
    SecurityContext context = this.contextCaptor.getValue();
    JwtAuthenticationToken retrievedToken = (JwtAuthenticationToken) context.getAuthentication();
    assertThat(retrievedToken.getToken().getSubject()).isEqualTo("some_user");
    assertThat(retrievedToken.getToken().getTokenValue()).isEqualTo("token");
    assertThat(retrievedToken.getToken().getHeaders()).containsEntry("header1", "value1");
  }

}
