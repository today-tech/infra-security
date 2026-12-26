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

package infra.security.web.context;

import org.junit.jupiter.api.Test;

import java.util.function.Supplier;

import infra.security.authentication.TestAuthentication;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * @author Rob Winch
 */
class RequestAttributeSecurityContextRepositoryTests {

  private MockRequest request = new MockRequest();

  private MockResponse response = new MockResponse();

  private RequestAttributeSecurityContextRepository repository = new RequestAttributeSecurityContextRepository();

  private SecurityContext expectedSecurityContext = new SecurityContextImpl(TestAuthentication.authenticatedUser());

  @Test
  void setSecurityContextHolderStrategyWhenNullThenThrowsIllegalArgumentException() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.repository.setSecurityContextHolderStrategy(null))
				.withMessage("securityContextHolderStrategy is required");
		// @formatter:on
  }

  @Test
  void saveContextAndLoadContextThenFound() {
    this.repository.saveContext(this.expectedSecurityContext, new MockServerHttpExchange(request, response));
    SecurityContext securityContext = this.repository
            .loadContext(new MockServerHttpExchange(this.request, this.response));
    assertThat(securityContext).isEqualTo(this.expectedSecurityContext);
  }

  @Test
  void saveContextWhenLoadContextAndNewRequestThenNotFound() {
    this.repository.saveContext(this.expectedSecurityContext, new MockServerHttpExchange(request, response));
    SecurityContext securityContext = this.repository
            .loadContext(new MockServerHttpExchange(new MockRequest(), new MockResponse()));
    assertThat(securityContext).isEqualTo(SecurityContextHolder.createEmptyContext());
  }

  @Test
  void containsContextWhenNotSavedThenFalse() {
    assertThat(this.repository.containsContext(new MockServerHttpExchange(request))).isFalse();
  }

  @Test
  void containsContextWhenSavedThenTrue() {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.repository.saveContext(this.expectedSecurityContext, context);
    assertThat(this.repository.containsContext(context)).isTrue();
  }

  @Test
  void loadDeferredContextWhenNotPresentThenEmptyContext() {
    Supplier<SecurityContext> deferredContext = this.repository.loadDeferredContext(new MockServerHttpExchange(request, response));
    assertThat(deferredContext.get()).isEqualTo(SecurityContextHolder.createEmptyContext());
  }

  @Test
  void loadContextWhenNotPresentThenEmptyContext() {
    SecurityContext context = this.repository
            .loadContext(new MockServerHttpExchange(this.request, this.response));
    assertThat(context).isEqualTo(SecurityContextHolder.createEmptyContext());
  }

  @Test
  void loadContextWhenCustomSecurityContextHolderStrategySetThenUsed() {
    SecurityContextHolderStrategy securityContextHolderStrategy = mock(SecurityContextHolderStrategy.class);
    given(securityContextHolderStrategy.createEmptyContext()).willReturn(new SecurityContextImpl());
    this.repository.setSecurityContextHolderStrategy(securityContextHolderStrategy);

    Supplier<SecurityContext> deferredContext = this.repository.loadDeferredContext(new MockServerHttpExchange(request, response));
    assertThat(deferredContext.get()).isNotNull();
    verify(securityContextHolderStrategy).createEmptyContext();
    verifyNoMoreInteractions(securityContextHolderStrategy);
  }

}
