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
import org.mockito.ArgumentMatchers;

import java.time.Instant;

import infra.security.authentication.ott.DefaultOneTimeToken;
import infra.security.authentication.ott.GenerateOneTimeTokenRequest;
import infra.security.authentication.ott.OneTimeTokenService;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.web.servlet.TestMockHttpServletRequests.post;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * @author Max Batischev
 */
public class GenerateOneTimeTokenFilterTests {

  private final OneTimeTokenService oneTimeTokenService = mock(OneTimeTokenService.class);

  private final RedirectOneTimeTokenGenerationSuccessHandler successHandler = new RedirectOneTimeTokenGenerationSuccessHandler(
          "/login/ott");

  private static final String TOKEN = "token";

  private static final String USERNAME = "user";

  private MockRequest request;

  private final MockResponse response = new MockResponse();

  private final MockFilterChain filterChain = new MockFilterChain();

  @BeforeEach
  void setup() {
    this.request = post("/ott/generate").build();
  }

  @Test
  void filterWhenUsernameFormParamIsPresentThenSuccess() throws Exception {
    given(this.oneTimeTokenService.generate(ArgumentMatchers.any(GenerateOneTimeTokenRequest.class)))
            .willReturn(new DefaultOneTimeToken(TOKEN, USERNAME, Instant.now()));
    this.request.setParameter("username", USERNAME);

    GenerateOneTimeTokenFilter filter = new GenerateOneTimeTokenFilter(this.oneTimeTokenService,
            this.successHandler);

    filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain);

    verify(this.oneTimeTokenService).generate(ArgumentMatchers.any(GenerateOneTimeTokenRequest.class));
    assertThat(this.response.getRedirectedUrl()).isEqualTo("/login/ott");
  }

  @Test
  void filterWhenUsernameFormParamIsEmptyThenNull() throws Exception {
    given(this.oneTimeTokenService.generate(ArgumentMatchers.any(GenerateOneTimeTokenRequest.class)))
            .willReturn((new DefaultOneTimeToken(TOKEN, USERNAME, Instant.now())));

    GenerateOneTimeTokenFilter filter = new GenerateOneTimeTokenFilter(this.oneTimeTokenService,
            this.successHandler);

    filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain);

    verify(this.oneTimeTokenService, never()).generate(ArgumentMatchers.any(GenerateOneTimeTokenRequest.class));
  }

  @Test
  public void constructorWhenOneTimeTokenServiceNullThenIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new GenerateOneTimeTokenFilter(null, this.successHandler));
  }

  @Test
  public void setWhenRequestMatcherNullThenIllegalArgumentException() {
    GenerateOneTimeTokenFilter filter = new GenerateOneTimeTokenFilter(this.oneTimeTokenService,
            this.successHandler);
    assertThatIllegalArgumentException()
            .isThrownBy(() -> filter.setRequestMatcher(null));
  }

  @Test
  void filterWhenUsernameFormParamIsEmptyButRequestResolverCanResolveThenSuccess()
          throws Exception {
    GenerateOneTimeTokenRequestResolver requestResolver = mock();
    given(this.oneTimeTokenService.generate(ArgumentMatchers.any(GenerateOneTimeTokenRequest.class)))
            .willReturn((new DefaultOneTimeToken(TOKEN, USERNAME, Instant.now())));
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(requestResolver.resolve(context)).willReturn(new GenerateOneTimeTokenRequest(USERNAME));

    GenerateOneTimeTokenFilter filter = new GenerateOneTimeTokenFilter(this.oneTimeTokenService, this.successHandler);
    filter.setRequestResolver(requestResolver);

    filter.doFilter(context, this.filterChain);

    verify(this.oneTimeTokenService).generate(ArgumentMatchers.any(GenerateOneTimeTokenRequest.class));
    assertThat(this.response.getRedirectedUrl()).isEqualTo("/login/ott");
  }

}
