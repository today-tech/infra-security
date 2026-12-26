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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.ArrayList;
import java.util.List;

import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.context.DeferredSecurityContext;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Tests for {@link DelegatingSecurityContextRepository}.
 *
 * @author Steve Riesenberg
 */
public class DelegatingSecurityContextRepositoryTests {

  private MockRequest request;

  private MockResponse response;

  private MockServerHttpExchange context;

  private SecurityContextHolderStrategy strategy;

  private SecurityContext securityContext;

  @BeforeEach
  public void setUp() {
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.context = new MockServerHttpExchange(request, response);
    this.strategy = mock(SecurityContextHolderStrategy.class);
    this.securityContext = mock(SecurityContext.class);
  }

  @ParameterizedTest
  @CsvSource({ "0,false", "1,false", "2,false", "-1,true" })
  public void loadDeferredContextWhenIsGeneratedThenReturnsSecurityContext(int expectedIndex, boolean isGenerated) {
    SecurityContext actualSecurityContext = new SecurityContextImpl(
            new TestingAuthenticationToken("user", "password"));
    SecurityContext emptySecurityContext = new SecurityContextImpl();
    given(this.strategy.createEmptyContext()).willReturn(emptySecurityContext);
    List<SecurityContextRepository> delegates = new ArrayList<>();
    for (int i = 0; i < 3; i++) {
      SecurityContext context = (i == expectedIndex) ? actualSecurityContext : null;
      SecurityContextRepository repository = mock(SecurityContextRepository.class);
      SupplierDeferredSecurityContext supplier = new SupplierDeferredSecurityContext(() -> context,
              this.strategy);
      given(repository.loadDeferredContext(this.context)).willReturn(supplier);
      delegates.add(repository);
    }

    DelegatingSecurityContextRepository repository = new DelegatingSecurityContextRepository(delegates);
    DeferredSecurityContext deferredSecurityContext = repository.loadDeferredContext(this.context);
    SecurityContext expectedSecurityContext = (isGenerated) ? emptySecurityContext : actualSecurityContext;
    assertThat(deferredSecurityContext.get()).isEqualTo(expectedSecurityContext);
    assertThat(deferredSecurityContext.isGenerated()).isEqualTo(isGenerated);

    for (SecurityContextRepository delegate : delegates) {
      verify(delegate).loadDeferredContext(this.context);
      verifyNoMoreInteractions(delegate);
    }
  }

  @Test
  public void saveContextAlwaysCallsDelegates() {
    List<SecurityContextRepository> delegates = new ArrayList<>();
    for (int i = 0; i < 3; i++) {
      SecurityContextRepository repository = mock(SecurityContextRepository.class);
      delegates.add(repository);
    }

    DelegatingSecurityContextRepository repository = new DelegatingSecurityContextRepository(delegates);
    repository.saveContext(this.securityContext, context);
    for (SecurityContextRepository delegate : delegates) {
      verify(delegate).saveContext(this.securityContext, context);
      verifyNoMoreInteractions(delegate);
    }
  }

  @Test
  public void containsContextWhenAllDelegatesReturnFalseThenReturnsFalse() {
    List<SecurityContextRepository> delegates = new ArrayList<>();
    for (int i = 0; i < 3; i++) {
      SecurityContextRepository repository = mock(SecurityContextRepository.class);
      given(repository.containsContext(this.context)).willReturn(false);
      delegates.add(repository);
    }

    DelegatingSecurityContextRepository repository = new DelegatingSecurityContextRepository(delegates);
    assertThat(repository.containsContext(this.context)).isFalse();
    for (SecurityContextRepository delegate : delegates) {
      verify(delegate).containsContext(this.context);
      verifyNoMoreInteractions(delegate);
    }
  }

  @Test
  public void containsContextWhenFirstDelegatesReturnTrueThenReturnsTrue() {
    List<SecurityContextRepository> delegates = new ArrayList<>();
    for (int i = 0; i < 3; i++) {
      SecurityContextRepository repository = mock(SecurityContextRepository.class);
      given(repository.containsContext(this.context)).willReturn(true);
      delegates.add(repository);
    }

    DelegatingSecurityContextRepository repository = new DelegatingSecurityContextRepository(delegates);
    assertThat(repository.containsContext(this.context)).isTrue();
    verify(delegates.get(0)).containsContext(this.context);
    verifyNoInteractions(delegates.get(1));
    verifyNoInteractions(delegates.get(2));
  }

  @Test
  public void loadContextWhenSecondDelegateReturnsThenContextFromSecondDelegate() {
    SecurityContextRepository delegate1 = mock(SecurityContextRepository.class);
    SecurityContextRepository delegate2 = mock(SecurityContextRepository.class);
    MockServerHttpExchange holder = new MockServerHttpExchange(this.request, this.response);
    SecurityContext securityContext1 = mock(SecurityContext.class);
    SecurityContext securityContext2 = mock(SecurityContext.class);

    given(delegate1.loadContext(holder)).willReturn(securityContext1);
    given(delegate1.containsContext(holder)).willReturn(false);
    given(delegate2.loadContext(holder)).willReturn(securityContext2);
    given(delegate2.containsContext(holder)).willReturn(true);

    DelegatingSecurityContextRepository repository = new DelegatingSecurityContextRepository(delegate1, delegate2);
    SecurityContext returnedSecurityContext = repository.loadContext(holder);

    assertThat(returnedSecurityContext).isSameAs(securityContext2);
  }

  @Test
  public void loadContextWhenBothDelegateReturnsThenContextFromSecondDelegate() {
    SecurityContextRepository delegate1 = mock(SecurityContextRepository.class);
    SecurityContextRepository delegate2 = mock(SecurityContextRepository.class);
    MockServerHttpExchange holder = new MockServerHttpExchange(this.request, this.response);
    SecurityContext securityContext1 = mock(SecurityContext.class);
    SecurityContext securityContext2 = mock(SecurityContext.class);

    given(delegate1.loadContext(holder)).willReturn(securityContext1);
    given(delegate1.containsContext(holder)).willReturn(true);
    given(delegate2.loadContext(holder)).willReturn(securityContext2);
    given(delegate2.containsContext(holder)).willReturn(true);

    DelegatingSecurityContextRepository repository = new DelegatingSecurityContextRepository(delegate1, delegate2);
    SecurityContext returnedSecurityContext = repository.loadContext(holder);

    assertThat(returnedSecurityContext).isSameAs(securityContext2);
  }

  @Test
  public void loadContextWhenFirstDelegateReturnsThenContextFromFirstDelegate() {
    SecurityContextRepository delegate1 = mock(SecurityContextRepository.class);
    SecurityContextRepository delegate2 = mock(SecurityContextRepository.class);
    MockServerHttpExchange holder = new MockServerHttpExchange(this.request, this.response);
    SecurityContext securityContext1 = mock(SecurityContext.class);
    SecurityContext securityContext2 = mock(SecurityContext.class);

    given(delegate1.loadContext(holder)).willReturn(securityContext1);
    given(delegate1.containsContext(holder)).willReturn(true);
    given(delegate2.loadContext(holder)).willReturn(securityContext2);
    given(delegate2.containsContext(holder)).willReturn(false);

    DelegatingSecurityContextRepository repository = new DelegatingSecurityContextRepository(delegate1, delegate2);
    SecurityContext returnedSecurityContext = repository.loadContext(holder);

    assertThat(returnedSecurityContext).isSameAs(securityContext1);
  }

}
