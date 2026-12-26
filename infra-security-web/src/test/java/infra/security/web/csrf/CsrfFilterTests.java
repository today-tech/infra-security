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

package infra.security.web.csrf;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Base64;

import infra.http.HttpStatus;
import infra.security.access.AccessDeniedException;
import infra.security.crypto.codec.Utf8;
import infra.security.web.access.AccessDeniedHandler;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.web.csrf.CsrfTokenAssert.assertThatCsrfToken;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * @author Rob Winch
 *
 */
@ExtendWith(MockitoExtension.class)
public class CsrfFilterTests {

  @Mock
  private RequestMatcher requestMatcher;

  @Mock
  private CsrfTokenRepository tokenRepository;

  @Mock
  private FilterChain filterChain;

  @Mock
  private AccessDeniedHandler deniedHandler;

  private MockRequest request;

  private MockResponse response;

  private CsrfToken token;

  private String csrfAttrName = "_csrf";

  private CsrfFilter filter;

  @BeforeEach
  public void setup() {
    this.token = new DefaultCsrfToken("headerName", "paramName", "csrfTokenValue");
    resetRequestResponse();
    this.filter = createCsrfFilter(this.tokenRepository);
  }

  private CsrfFilter createCsrfFilter(CsrfTokenRepository repository) {
    CsrfFilter filter = new CsrfFilter(repository);
    filter.setRequireCsrfProtectionMatcher(this.requestMatcher);
    filter.setAccessDeniedHandler(this.deniedHandler);
    return filter;
  }

  private void resetRequestResponse() {
    this.request = new MockRequest();
    this.response = new MockResponse();
  }

  @Test
  public void constructorNullRepository() {
    assertThatIllegalArgumentException().isThrownBy(() -> new CsrfFilter(null));
  }

  // SEC-2276
  @Test
  public void doFilterDoesNotSaveCsrfTokenUntilAccessed() throws Exception {
    this.filter = createCsrfFilter(this.tokenRepository);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.requestMatcher.matches(context)).willReturn(false);
    given(this.tokenRepository.generateToken(context)).willReturn(this.token);
    given(this.tokenRepository.loadDeferredToken(any())).willCallRealMethod();
    this.filter.doFilter(context, this.filterChain);
    CsrfToken attrToken = (CsrfToken) this.request.getAttribute(this.csrfAttrName);
    // no CsrfToken should have been saved yet
    verify(this.tokenRepository, times(0)).saveToken(any(CsrfToken.class), any(ServerHttpExchange.class));
    verify(this.filterChain).doFilter(context);
    // access the token
    attrToken.getToken();
    // now the CsrfToken should have been saved
    verify(this.tokenRepository).saveToken(eq(this.token), any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterAccessDeniedNoTokenPresent() throws Exception {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.requestMatcher.matches(context)).willReturn(true);
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(this.token, false);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    this.filter.doFilter(context, this.filterChain);
    assertThatCsrfToken(this.request.getAttribute(this.csrfAttrName)).isNotNull();
    assertThatCsrfToken(this.request.getAttribute(CsrfToken.class.getName())).isNotNull();
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    verify(this.deniedHandler).handle(eq(context), any(InvalidCsrfTokenException.class));
    verifyNoMoreInteractions(this.filterChain);
  }

  @Test
  public void doFilterAccessDeniedIncorrectTokenPresent() throws Exception {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.requestMatcher.matches(context)).willReturn(true);
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(this.token, false);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    this.request.setParameter(this.token.getParameterName(), this.token.getToken() + " INVALID");
    this.filter.doFilter(context, this.filterChain);
    assertThatCsrfToken(this.request.getAttribute(this.csrfAttrName)).isNotNull();
    assertThatCsrfToken(this.request.getAttribute(CsrfToken.class.getName())).isNotNull();
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    verify(this.deniedHandler).handle(eq(context), any(InvalidCsrfTokenException.class));
    verifyNoMoreInteractions(this.filterChain);
  }

  @Test
  public void doFilterAccessDeniedIncorrectTokenPresentHeader() throws Exception {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.requestMatcher.matches(context)).willReturn(true);
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(this.token, false);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    this.request.addHeader(this.token.getHeaderName(), this.token.getToken() + " INVALID");
    this.filter.doFilter(context, this.filterChain);
    assertThatCsrfToken(this.request.getAttribute(this.csrfAttrName)).isNotNull();
    assertThatCsrfToken(this.request.getAttribute(CsrfToken.class.getName())).isNotNull();
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    verify(this.deniedHandler).handle(eq(context), any(InvalidCsrfTokenException.class));
    verifyNoMoreInteractions(this.filterChain);
  }

  @Test
  public void doFilterAccessDeniedIncorrectTokenPresentHeaderPreferredOverParameter()
          throws Exception {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.requestMatcher.matches(context)).willReturn(true);
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(this.token, false);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    CsrfTokenRequestHandler handler = new XorCsrfTokenRequestAttributeHandler();
    handler.handle(context, () -> this.token);
    CsrfToken csrfToken = (CsrfToken) this.request.getAttribute(CsrfToken.class.getName());
    this.request.setParameter(csrfToken.getParameterName(), csrfToken.getToken());
    this.request.addHeader(csrfToken.getHeaderName(), csrfToken.getToken() + " INVALID");
    this.filter.doFilter(context, this.filterChain);
    assertThatCsrfToken(this.request.getAttribute(this.csrfAttrName)).isNotNull();
    assertThatCsrfToken(this.request.getAttribute(CsrfToken.class.getName())).isNotNull();
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    verify(this.deniedHandler).handle(eq(context), any(InvalidCsrfTokenException.class));
    verifyNoMoreInteractions(this.filterChain);
  }

  @Test
  public void doFilterNotCsrfRequestExistingToken() throws Exception {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.requestMatcher.matches(context)).willReturn(false);
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(this.token, false);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    this.filter.doFilter(context, this.filterChain);
    assertThatCsrfToken(this.request.getAttribute(this.csrfAttrName)).isNotNull();
    assertThatCsrfToken(this.request.getAttribute(CsrfToken.class.getName())).isNotNull();
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    verify(this.filterChain).doFilter(context);
    verifyNoMoreInteractions(this.deniedHandler);
  }

  @Test
  public void doFilterNotCsrfRequestGenerateToken() throws Exception {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.requestMatcher.matches(context)).willReturn(false);
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(this.token, true);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    this.filter.doFilter(context, this.filterChain);
    assertThatCsrfToken(this.request.getAttribute(this.csrfAttrName)).isNotNull();
    assertThatCsrfToken(this.request.getAttribute(CsrfToken.class.getName())).isNotNull();
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    verify(this.filterChain).doFilter(eq(context));
    verifyNoMoreInteractions(this.deniedHandler);
  }

  @Test
  public void doFilterIsCsrfRequestExistingTokenHeader() throws Exception {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.requestMatcher.matches(context)).willReturn(true);
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(this.token, false);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    CsrfTokenRequestHandler handler = new XorCsrfTokenRequestAttributeHandler();
    handler.handle(context, () -> this.token);
    CsrfToken csrfToken = (CsrfToken) this.request.getAttribute(CsrfToken.class.getName());
    this.request.addHeader(csrfToken.getHeaderName(), csrfToken.getToken());
    this.filter.doFilter(context, this.filterChain);
    assertThatCsrfToken(this.request.getAttribute(this.csrfAttrName)).isNotNull();
    assertThatCsrfToken(this.request.getAttribute(CsrfToken.class.getName())).isNotNull();
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    verify(this.filterChain).doFilter(eq(context));
    verifyNoMoreInteractions(this.deniedHandler);
  }

  @Test
  public void doFilterIsCsrfRequestExistingTokenHeaderPreferredOverInvalidParam()
          throws Exception {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.requestMatcher.matches(context)).willReturn(true);
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(this.token, false);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    CsrfTokenRequestHandler handler = new XorCsrfTokenRequestAttributeHandler();
    handler.handle(context, () -> this.token);
    CsrfToken csrfToken = (CsrfToken) this.request.getAttribute(CsrfToken.class.getName());
    this.request.setParameter(csrfToken.getParameterName(), csrfToken.getToken() + " INVALID");
    this.request.addHeader(csrfToken.getHeaderName(), csrfToken.getToken());
    this.filter.doFilter(context, this.filterChain);
    assertThatCsrfToken(this.request.getAttribute(this.csrfAttrName)).isNotNull();
    assertThatCsrfToken(this.request.getAttribute(CsrfToken.class.getName())).isNotNull();
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    verify(this.filterChain).doFilter(eq(context));
    verifyNoMoreInteractions(this.deniedHandler);
  }

  @Test
  public void doFilterIsCsrfRequestExistingToken() throws Exception {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.requestMatcher.matches(context)).willReturn(true);
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(this.token, false);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    CsrfTokenRequestHandler handler = new XorCsrfTokenRequestAttributeHandler();
    handler.handle(context, () -> this.token);
    CsrfToken csrfToken = (CsrfToken) this.request.getAttribute(CsrfToken.class.getName());
    this.request.setParameter(csrfToken.getParameterName(), csrfToken.getToken());
    this.filter.doFilter(context, this.filterChain);
    assertThatCsrfToken(this.request.getAttribute(this.csrfAttrName)).isNotNull();
    assertThatCsrfToken(this.request.getAttribute(CsrfToken.class.getName())).isNotNull();
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    verify(this.filterChain).doFilter(context);
    verifyNoMoreInteractions(this.deniedHandler);
    verify(this.tokenRepository, never()).saveToken(any(CsrfToken.class), any(ServerHttpExchange.class));
  }

  @Test
  public void doFilterIsCsrfRequestGenerateToken() throws Exception {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.requestMatcher.matches(context)).willReturn(true);
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(this.token, true);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    CsrfTokenRequestHandler handler = new XorCsrfTokenRequestAttributeHandler();
    handler.handle(context, () -> this.token);
    CsrfToken csrfToken = (CsrfToken) this.request.getAttribute(CsrfToken.class.getName());
    this.request.setParameter(csrfToken.getParameterName(), csrfToken.getToken());
    this.filter.doFilter(context, this.filterChain);
    assertThatCsrfToken(this.request.getAttribute(this.csrfAttrName)).isNotNull();
    assertThatCsrfToken(this.request.getAttribute(CsrfToken.class.getName())).isNotNull();
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    verify(this.filterChain).doFilter(eq(context));
    verifyNoMoreInteractions(this.deniedHandler);
  }

  @Test
  public void doFilterDefaultRequireCsrfProtectionMatcherAllowedMethods() throws Exception {
    this.filter = new CsrfFilter(this.tokenRepository);
    this.filter.setAccessDeniedHandler(this.deniedHandler);
    for (String method : Arrays.asList("GET", "TRACE", "OPTIONS", "HEAD")) {
      resetRequestResponse();
      MockServerHttpExchange context = new MockServerHttpExchange(request, response);
      given(this.tokenRepository.loadDeferredToken(context))
              .willReturn(new TestDeferredCsrfToken(this.token, false));
      this.request.setMethod(method);
      this.filter.doFilter(context, this.filterChain);
      verify(this.filterChain).doFilter(eq(context));
      verifyNoMoreInteractions(this.deniedHandler);
    }
  }

  /**
   * SEC-2292 Should not allow other cases through since spec states HTTP method is case
   * sensitive https://www.w3.org/Protocols/rfc2616/rfc2616-sec5.html#sec5.1.1
   *
   * @throws Exception if an error occurs
   *
   */
  @Test
  public void doFilterDefaultRequireCsrfProtectionMatcherAllowedMethodsCaseSensitive() throws Exception {
    this.filter = new CsrfFilter(this.tokenRepository);
    this.filter.setAccessDeniedHandler(this.deniedHandler);
    for (String method : Arrays.asList("get", "TrAcE", "oPTIOnS", "hEaD")) {
      resetRequestResponse();
      MockServerHttpExchange context = new MockServerHttpExchange(request, response);
      given(this.tokenRepository.loadDeferredToken(context))
              .willReturn(new TestDeferredCsrfToken(this.token, false));
      this.request.setMethod(method);
      this.filter.doFilter(context, this.filterChain);
      verify(this.deniedHandler).handle(eq(context), any(InvalidCsrfTokenException.class));
      verifyNoMoreInteractions(this.filterChain);
    }
  }

  @Test
  public void doFilterDefaultRequireCsrfProtectionMatcherDeniedMethods() throws Exception {
    this.filter = new CsrfFilter(this.tokenRepository);
    this.filter.setAccessDeniedHandler(this.deniedHandler);
    for (String method : Arrays.asList("POST", "PUT", "PATCH", "DELETE", "INVALID")) {
      resetRequestResponse();
      MockServerHttpExchange context = new MockServerHttpExchange(request, response);
      given(this.tokenRepository.loadDeferredToken(context))
              .willReturn(new TestDeferredCsrfToken(this.token, false));
      this.request.setMethod(method);
      this.filter.doFilter(context, this.filterChain);
      verify(this.deniedHandler).handle(eq(context), any(InvalidCsrfTokenException.class));
      verifyNoMoreInteractions(this.filterChain);
    }
  }

  @Test
  public void doFilterDefaultAccessDenied() throws Exception {
    this.filter = new CsrfFilter(this.tokenRepository);
    this.filter.setRequireCsrfProtectionMatcher(this.requestMatcher);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.requestMatcher.matches(context)).willReturn(true);
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(this.token, false);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    this.filter.doFilter(context, this.filterChain);
    assertThatCsrfToken(this.request.getAttribute(this.csrfAttrName)).isNotNull();
    assertThatCsrfToken(this.request.getAttribute(CsrfToken.class.getName())).isNotNull();
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.FORBIDDEN.value());
    verifyNoMoreInteractions(this.filterChain);
  }

  @Test
  public void doFilterWhenSkipRequestInvokedThenSkips() throws Exception {
    CsrfTokenRepository repository = mock(CsrfTokenRepository.class);
    CsrfFilter filter = new CsrfFilter(repository);
    lenient().when(repository.loadToken(any(ServerHttpExchange.class))).thenReturn(this.token);
    MockRequest request = new MockRequest();
    MockServerHttpExchange context = new MockServerHttpExchange(request);
    CsrfFilter.skipRequest(context);
    filter.doFilter(context, new MockFilterChain());
    verifyNoMoreInteractions(repository);
  }

  // gh-9561
  @Test
  public void doFilterWhenTokenIsNullThenNoNullPointer() throws Exception {
    CsrfFilter filter = createCsrfFilter(this.tokenRepository);
    CsrfToken token = mock(CsrfToken.class);
    given(token.getToken()).willReturn(null);
    given(token.getHeaderName()).willReturn(this.token.getHeaderName());
    given(token.getParameterName()).willReturn(this.token.getParameterName());
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(token, false);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    given(this.requestMatcher.matches(context)).willReturn(true);
    filter.doFilter(context, this.filterChain);
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    assertThat(this.response.getStatus()).isEqualTo(200);
  }

  @Test
  public void doFilterWhenRequestHandlerThenUsed() throws Exception {
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(this.token, false);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    CsrfTokenRequestHandler requestHandler = mock(CsrfTokenRequestHandler.class);
    this.filter = createCsrfFilter(this.tokenRepository);
    this.filter.setRequestHandler(requestHandler);
    this.request.setParameter(this.token.getParameterName(), this.token.getToken());
    this.filter.doFilter(context, this.filterChain);
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    verify(this.tokenRepository).loadDeferredToken(context);
    verify(requestHandler).handle(any(), any());
    verify(this.filterChain).doFilter(context);
  }

  @Test
  public void doFilterWhenXorCsrfTokenRequestAttributeHandlerAndValidTokenThenSuccess() throws Exception {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.requestMatcher.matches(context)).willReturn(false);
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(this.token, false);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    this.filter.doFilter(context, this.filterChain);
    assertThat(this.request.getAttribute(CsrfToken.class.getName())).isNotNull();
    assertThat(this.request.getAttribute("_csrf")).isNotNull();
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    verify(this.filterChain).doFilter(context);
    assertThat(this.response.getStatus()).isEqualTo(200);

    CsrfToken csrfTokenAttribute = (CsrfToken) this.request.getAttribute(CsrfToken.class.getName());
    byte[] csrfTokenAttributeBytes = Base64.getUrlDecoder().decode(csrfTokenAttribute.getToken());
    byte[] actualTokenBytes = Utf8.encode(this.token.getToken());
    // XOR'd token length is 2x due to containing the random bytes
    assertThat(csrfTokenAttributeBytes).hasSize(actualTokenBytes.length * 2);

    given(this.requestMatcher.matches(context)).willReturn(true);
    this.request.setParameter(this.token.getParameterName(), csrfTokenAttribute.getToken());
    this.filter.doFilter(context, this.filterChain);
    verify(this.filterChain, times(2)).doFilter(context);
  }

  @Test
  public void doFilterWhenXorCsrfTokenRequestAttributeHandlerAndRawTokenThenAccessDeniedException() throws Exception {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.requestMatcher.matches(context)).willReturn(true);
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(this.token, false);
    given(this.tokenRepository.loadDeferredToken(context)).willReturn(deferredCsrfToken);
    this.request.setParameter(this.token.getParameterName(), this.token.getToken());
    this.filter.doFilter(context, this.filterChain);
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);
    verify(this.deniedHandler).handle(eq(context), any(AccessDeniedException.class));
    verifyNoMoreInteractions(this.filterChain);
  }

  @Test
  public void setRequireCsrfProtectionMatcherNull() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setRequireCsrfProtectionMatcher(null));
  }

  @Test
  public void setAccessDeniedHandlerNull() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setAccessDeniedHandler(null));
  }

  // This ensures that the Session on get requests unless the CsrfToken is used
  @Test
  public void doFilterWhenCsrfRequestAttributeNameThenNoCsrfTokenMethodInvokedOnGet()
          throws Exception {
    CsrfFilter filter = createCsrfFilter(this.tokenRepository);
    String csrfAttrName = "_csrf";
    CsrfTokenRequestAttributeHandler requestHandler = new XorCsrfTokenRequestAttributeHandler();
    requestHandler.setCsrfRequestAttributeName(csrfAttrName);
    filter.setRequestHandler(requestHandler);
    CsrfToken expectedCsrfToken = mock(CsrfToken.class);
    DeferredCsrfToken deferredCsrfToken = new TestDeferredCsrfToken(expectedCsrfToken, true);
    given(this.tokenRepository.loadDeferredToken(new MockServerHttpExchange(request, response))).willReturn(deferredCsrfToken);

    filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.request.getAttribute(DeferredCsrfToken.class.getName())).isSameAs(deferredCsrfToken);

    verifyNoInteractions(expectedCsrfToken);
    CsrfToken tokenFromRequest = (CsrfToken) this.request.getAttribute(csrfAttrName);
    assertThatCsrfToken(tokenFromRequest).isNotNull();
  }

}
