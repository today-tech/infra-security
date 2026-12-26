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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.function.Supplier;

import infra.security.authentication.TestAuthentication;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

@ExtendWith(MockitoExtension.class)
class SecurityContextHolderFilterTests {

  private static final String FILTER_APPLIED = "infra.security.web.context.SecurityContextHolderFilter.APPLIED";

  @Mock
  private SecurityContextRepository repository;

  @Mock
  private SecurityContextHolderStrategy strategy;

  @Mock
  private ServerHttpExchange request;

  @Mock
  private MockResponse response;

  @Captor
  private ArgumentCaptor<ServerHttpExchange> requestArg;

  private SecurityContextHolderFilter filter;

  @BeforeEach
  void setup() {
    this.filter = new SecurityContextHolderFilter(this.repository);
  }

  @AfterEach
  void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  void doFilterThenSetsAndClearsSecurityContextHolder() throws Exception {
    Authentication authentication = TestAuthentication.authenticatedUser();
    SecurityContext expectedContext = new SecurityContextImpl(authentication);
    given(this.repository.loadDeferredContext(this.requestArg.capture()))
            .willReturn(new SupplierDeferredSecurityContext(() -> expectedContext, this.strategy));
    FilterChain filterChain = (request) -> assertThat(SecurityContextHolder.getContext())
            .isEqualTo(expectedContext);

    this.filter.doFilter(this.request, filterChain);

    assertThat(SecurityContextHolder.getContext()).isEqualTo(SecurityContextHolder.createEmptyContext());
  }

  @Test
  void doFilterThenSetsAndClearsSecurityContextHolderStrategy() throws Exception {
    Authentication authentication = TestAuthentication.authenticatedUser();
    SecurityContext expectedContext = new SecurityContextImpl(authentication);
    given(this.repository.loadDeferredContext(this.requestArg.capture()))
            .willReturn(new SupplierDeferredSecurityContext(() -> expectedContext, this.strategy));
    FilterChain filterChain = (request) -> {
    };

    this.filter.setSecurityContextHolderStrategy(this.strategy);
    this.filter.doFilter(this.request, filterChain);

    ArgumentCaptor<Supplier<SecurityContext>> deferredContextArg = ArgumentCaptor.forClass(Supplier.class);
    verify(this.strategy).setDeferredContext(deferredContextArg.capture());
    assertThat(deferredContextArg.getValue().get()).isEqualTo(expectedContext);
    verify(this.strategy).clearContext();
  }

  @Test
  void doFilterWhenFilterAppliedThenDoNothing() throws Exception {
    given(this.request.getAttribute(FILTER_APPLIED)).willReturn(true);
    this.filter.doFilter(this.request, new MockFilterChain());
    verify(this.request, times(1)).getAttribute(FILTER_APPLIED);
    verifyNoInteractions(this.repository, this.response);
  }

  @Test
  void doFilterWhenNotAppliedThenSetsAndRemovesAttribute() throws Exception {
    given(this.repository.loadDeferredContext(this.requestArg.capture()))
            .willReturn(new SupplierDeferredSecurityContext(SecurityContextHolder::createEmptyContext, this.strategy));

    this.filter.doFilter(this.request, new MockFilterChain());

    InOrder inOrder = inOrder(this.request, this.repository);
    inOrder.verify(this.request).setAttribute(FILTER_APPLIED, true);
    inOrder.verify(this.repository).loadDeferredContext(this.request);
    inOrder.verify(this.request).removeAttribute(FILTER_APPLIED);
  }

}
