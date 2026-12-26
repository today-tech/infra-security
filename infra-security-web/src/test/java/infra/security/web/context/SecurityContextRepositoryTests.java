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

import infra.security.core.context.DeferredSecurityContext;
import infra.security.core.context.SecurityContextImpl;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * @author Rob Winch
 */
class SecurityContextRepositoryTests {

  SecurityContextRepository repository = spy(SecurityContextRepository.class);

  @Test
  void loadContextHttpRequestResponseHolderWhenInvokeSupplierTwiceThenOnlyInvokesLoadContextOnce() {
    given(this.repository.loadContext(any(MockServerHttpExchange.class))).willReturn(new SecurityContextImpl());
    DeferredSecurityContext deferredContext = this.repository.loadDeferredContext(mock(ServerHttpExchange.class));
    verify(this.repository).loadDeferredContext(any(ServerHttpExchange.class));
    deferredContext.get();
    verify(this.repository).loadContext(any());
    deferredContext.get();
    verifyNoMoreInteractions(this.repository);
  }

}
