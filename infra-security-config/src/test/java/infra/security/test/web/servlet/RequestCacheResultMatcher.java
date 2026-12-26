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

package infra.security.test.web.servlet;

import infra.security.web.savedrequest.HttpSessionRequestCache;
import infra.security.web.savedrequest.RequestCache;
import infra.security.web.savedrequest.SavedRequest;
import infra.test.web.mock.ResultMatcher;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Ensures that the MockMvcResult redirects to the saved RequestCache.getRedirectUrl().
 */
public final class RequestCacheResultMatcher {

  /**
   * Verifies that the MockMvcResult redirects to the saved
   * RequestCache.getRedirectUrl().
   *
   * @return a ResultMatcher that performs the verification.
   */
  public static ResultMatcher redirectToCachedRequest() {
    return (mvcResult) -> {
      RequestCache requestCache = new HttpSessionRequestCache();
      MockResponse response = mvcResult.getResponse();
      SavedRequest savedRequest = requestCache.getRequest(mvcResult.getContext());
      assertThat(savedRequest).describedAs("savedRequest is required").isNotNull();
      String cachedRedirectUrl = savedRequest.getRedirectUrl();
      assertThat(response.getRedirectedUrl()).isEqualTo(cachedRedirectUrl);
    };
  }

  private RequestCacheResultMatcher() {
  }

}
