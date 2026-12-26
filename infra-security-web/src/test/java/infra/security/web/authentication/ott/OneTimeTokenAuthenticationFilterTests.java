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

package infra.security.web.authentication.ott;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.http.HttpStatus;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.ott.OneTimeTokenAuthentication;
import infra.security.core.authority.AuthorityUtils;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.web.FilterChain;
import infra.web.mock.DefaultMockContext;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link OneTimeTokenAuthenticationFilter}.
 *
 * @author Daniel Garnier-Moiroux
 */
@ExtendWith(MockitoExtension.class)
class OneTimeTokenAuthenticationFilterTests {

  @Mock
  private FilterChain chain;

  @Mock
  private AuthenticationManager authenticationManager;

  private final OneTimeTokenAuthenticationFilter filter = new OneTimeTokenAuthenticationFilter();

  private final MockResponse response = new MockResponse();

  @BeforeEach
  void setUp() {
    this.filter.setAuthenticationManager(this.authenticationManager);
  }

  @Test
  void setAuthenticationConverterWhenNullThenIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setAuthenticationConverter(null));
  }

  @Test
  void doFilterWhenUrlDoesNotMatchThenContinues() throws Exception {
    OneTimeTokenAuthenticationConverter converter = mock(OneTimeTokenAuthenticationConverter.class);
    MockResponse response = mock(MockResponse.class);
    this.filter.setAuthenticationConverter(converter);
    this.filter.doFilter(ctx(post("/nomatch")), this.chain);
    verifyNoInteractions(converter, response);
    verify(this.chain).doFilter(any());
  }

  @Test
  void doFilterWhenMethodDoesNotMatchThenContinues() throws Exception {
    OneTimeTokenAuthenticationConverter converter = mock(OneTimeTokenAuthenticationConverter.class);
    MockResponse response = mock(MockResponse.class);
    this.filter.setAuthenticationConverter(converter);
    this.filter.doFilter(ctx(get("/login/ott")), this.chain);
    verifyNoInteractions(converter, response);
    verify(this.chain).doFilter(any());
  }

  @Test
  void doFilterWhenMissingTokenThenPropagatesRequest() throws Exception {
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(ctx(post("/login/ott")), chain);
    verify(chain).doFilter(any());
  }

  @Test
  void doFilterWhenInvalidTokenThenUnauthorized() throws Exception {
    given(this.authenticationManager.authenticate(any())).willThrow(new BadCredentialsException("invalid token"));
    this.filter.doFilter(ctx(post("/login/ott").param("token", "some-token-value")), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.UNAUTHORIZED.value());
    verifyNoInteractions(this.chain);
  }

  @Test
  void doFilterWhenValidThenRedirectsToSavedRequest() throws Exception {
    given(this.authenticationManager.authenticate(any()))
            .willReturn(new OneTimeTokenAuthentication("username", AuthorityUtils.NO_AUTHORITIES));
    this.filter.doFilter(
            ctx(post("/login/ott").param("token", "some-token-value")), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.FOUND.value());
    assertThat(this.response.getHeader("location")).endsWith("/");
  }

  private MockServerHttpExchange ctx(MockHttpRequestBuilder builder) {
    return new MockServerHttpExchange(builder.buildRequest(new DefaultMockContext()), this.response);
  }

}
