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

import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import infra.security.core.Authentication;
import infra.security.web.RedirectStrategy;
import infra.security.web.savedrequest.RequestCache;
import infra.security.web.savedrequest.SavedRequest;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

public class SavedRequestAwareAuthenticationSuccessHandlerTests {

  @Test
  public void defaultUrlMuststartWithSlashOrHttpScheme() {
    SavedRequestAwareAuthenticationSuccessHandler handler = new SavedRequestAwareAuthenticationSuccessHandler();
    handler.setDefaultTargetUrl("/acceptableRelativeUrl");
    handler.setDefaultTargetUrl("https://some.site.org/index.html");
    handler.setDefaultTargetUrl("https://some.site.org/index.html");
    assertThatIllegalArgumentException().isThrownBy(() -> handler.setDefaultTargetUrl("missingSlash"));
  }

  @Test
  public void onAuthenticationSuccessHasSavedRequest() throws Exception {
    String redirectUrl = "http://localhost/appcontext/page";
    RedirectStrategy redirectStrategy = mock(RedirectStrategy.class);
    RequestCache requestCache = mock(RequestCache.class);
    SavedRequest savedRequest = mock(SavedRequest.class);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    given(savedRequest.getRedirectUrl()).willReturn(redirectUrl);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(requestCache.getRequest(context)).willReturn(savedRequest);
    SavedRequestAwareAuthenticationSuccessHandler handler = new SavedRequestAwareAuthenticationSuccessHandler();
    handler.setRequestCache(requestCache);
    handler.setRedirectStrategy(redirectStrategy);
    handler.onAuthenticationSuccess(context, mock(Authentication.class));
    verify(redirectStrategy).sendRedirect(context, redirectUrl);
  }

}
