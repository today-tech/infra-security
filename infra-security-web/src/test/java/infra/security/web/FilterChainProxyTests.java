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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.web;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;

import java.util.Collections;
import java.util.Iterator;
import java.util.List;

import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.web.firewall.FirewalledHttpExchange;
import infra.security.web.firewall.HttpFirewall;
import infra.security.web.firewall.RequestRejectedException;
import infra.security.web.firewall.RequestRejectedHandler;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.DelegatingServerHttpExchange;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationHandler;
import io.micrometer.observation.ObservationRegistry;

import static infra.security.web.TestMockHttpRequests.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.willAnswer;
import static org.mockito.BDDMockito.willThrow;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * @author Luke Taylor
 * @author Rob Winch
 */
public class FilterChainProxyTests {

  private FilterChainProxy fcp;

  private RequestMatcher matcher;

  private MockRequest request;

  private MockResponse response;

  private ServerHttpExchange requestContext;

  private FilterChain chain;

  private Filter filter;

  @BeforeEach
  public void setup() throws Exception {
    this.matcher = mock(RequestMatcher.class);
    this.filter = mock(Filter.class);
    willAnswer((inv) -> {
      Object[] args = inv.getArguments();
      FilterChain fc = (FilterChain) args[1];
      ServerHttpExchange extraWrapper = new DelegatingServerHttpExchange((ServerHttpExchange) args[0]);
      fc.doFilter(extraWrapper);
      return null;
    }).given(this.filter).doFilter(any(), any());
    this.fcp = new FilterChainProxy(new DefaultSecurityFilterChain(this.matcher, Collections.singletonList(this.filter)));
    this.fcp.setFilterChainValidator(mock(FilterChainProxy.FilterChainValidator.class));
    this.request = get("/path").build();
    this.response = new MockResponse();
    this.chain = mock(FilterChain.class);
    requestContext = new MockServerHttpExchange(request, response);
  }

  @AfterEach
  public void teardown() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void toStringCallSucceeds() {
    this.fcp.afterPropertiesSet();
    this.fcp.toString();
  }

  @Test
  public void securityFilterChainIsNotInvokedIfMatchFails() throws Exception {
    given(this.matcher.matches(any(ServerHttpExchange.class))).willReturn(false);
    this.fcp.doFilter(requestContext, this.chain);
    assertThat(this.fcp.getFilterChains()).hasSize(1);
    assertThat(this.fcp.getFilterChains().get(0).getFilters().get(0)).isSameAs(this.filter);
    verifyNoMoreInteractions(this.filter);
    // The actual filter chain should be invoked though
    verify(this.chain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void originalChainIsInvokedAfterSecurityChainIfMatchSucceeds() throws Exception {
    given(this.matcher.matches(any(ServerHttpExchange.class))).willReturn(true);
    this.fcp.doFilter(requestContext, this.chain);
    verify(this.filter).doFilter(any(ServerHttpExchange.class),
            any(FilterChain.class));
    verify(this.chain).doFilter(any(ServerHttpExchange.class));
  }

  @Test
  public void originalFilterChainIsInvokedIfMatchingSecurityChainIsEmpty() throws Exception {
    List<Filter> noFilters = Collections.emptyList();
    this.fcp = new FilterChainProxy(new DefaultSecurityFilterChain(this.matcher, noFilters));
    given(this.matcher.matches(any(ServerHttpExchange.class))).willReturn(true);
    this.fcp.doFilter(requestContext, this.chain);
    verify(this.chain).doFilter(any(ServerHttpExchange.class));
  }

  @ParameterizedTest
  @ValueSource(booleans = { true, false })
  void doFilterPreservesResponseWhenContinuingWithOriginalChain(boolean matches) throws Exception {
    given(this.matcher.matches(any())).willReturn(matches);
    this.requestContext.addCookie("theme", "dark");
    this.requestContext.setHeader("X-Request-Id", "123");
    this.fcp.doFilter(this.requestContext, this.chain);
    verify(this.chain).doFilter(any());
    assertThat(this.response.getCookie("theme")).isNotNull();
    assertThat(this.requestContext.responseHeaders().getFirst("X-Request-Id")).isEqualTo("123");
  }

  @Test
  public void requestIsWrappedForMatchingAndFilteringWhenMatchIsFound() throws Exception {
    given(this.matcher.matches(any())).willReturn(true);
    this.fcp.doFilter(requestContext, this.chain);
    verify(this.matcher).matches(any(FirewalledHttpExchange.class));
    verify(this.filter).doFilter(any(FirewalledHttpExchange.class), any(FilterChain.class));
    verify(this.chain).doFilter(any());
  }

  @Test
  public void requestIsWrappedForMatchingAndFilteringWhenMatchIsNotFound() throws Exception {
    given(this.matcher.matches(any(ServerHttpExchange.class))).willReturn(false);
    this.fcp.doFilter(requestContext, this.chain);
    verify(this.matcher).matches(any(FirewalledHttpExchange.class));
    verifyNoMoreInteractions(this.filter);
    verify(this.chain).doFilter(any(FirewalledHttpExchange.class));
  }

  @Test
  public void wrapperIsResetWhenNoMatchingFilters() throws Exception {
    HttpFirewall fw = mock(HttpFirewall.class);
    FirewalledHttpExchange fwr = mock(FirewalledHttpExchange.class);
    given(fwr.getRequestURI()).willReturn("/");
    this.fcp.setFirewall(fw);
    given(fw.getFirewalledContext(this.requestContext)).willReturn(fwr);
    given(this.matcher.matches(any(ServerHttpExchange.class))).willReturn(false);
    this.fcp.doFilter(requestContext, this.chain);
    verify(fwr).resetRequest();
  }

  // SEC-1639
  @Test
  public void bothWrappersAreResetWithNestedFcps() throws Exception {
    HttpFirewall fw = mock(HttpFirewall.class);
    FilterChainProxy firstFcp = new FilterChainProxy(new DefaultSecurityFilterChain(this.matcher, this.fcp));
    firstFcp.setFirewall(fw);
    this.fcp.setFirewall(fw);
    FirewalledHttpExchange firstFwr = mock(FirewalledHttpExchange.class, "firstFwr");
    given(firstFwr.getRequestURI()).willReturn("/");
    FirewalledHttpExchange fwr = mock(FirewalledHttpExchange.class, "fwr");
    given(fwr.getRequestURI()).willReturn("/");
    given(fw.getFirewalledContext(this.requestContext)).willReturn(firstFwr);
    given(fw.getFirewalledContext(firstFwr)).willReturn(fwr);
    given(fwr.delegate()).willReturn(firstFwr);
    given(firstFwr.delegate()).willReturn(this.requestContext);
    given(this.matcher.matches(any())).willReturn(true);
    firstFcp.doFilter(requestContext, this.chain);
    verify(firstFwr).resetRequest();
    verify(fwr).resetRequest();
  }

  @Test
  public void doFilterClearsSecurityContextHolder() throws Exception {
    given(this.matcher.matches(any(ServerHttpExchange.class))).willReturn(true);
    willAnswer((inv) -> {
      SecurityContextHolder.getContext()
              .setAuthentication(new TestingAuthenticationToken("username", "password"));
      return null;
    }).given(this.filter)
            .doFilter(any(ServerHttpExchange.class), any(FilterChain.class));
    this.fcp.doFilter(requestContext, this.chain);
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void doFilterWhenCustomSecurityContextHolderStrategyClearsSecurityContext() throws Exception {
    SecurityContextHolderStrategy strategy = mock(SecurityContextHolderStrategy.class);
    this.fcp.setSecurityContextHolderStrategy(strategy);
    given(this.matcher.matches(any(ServerHttpExchange.class))).willReturn(true);
    this.fcp.doFilter(requestContext, this.chain);
    verify(strategy).clearContext();
  }

  @Test
  public void doFilterClearsSecurityContextHolderWithException() throws Exception {
    given(this.matcher.matches(any(ServerHttpExchange.class))).willReturn(true);
    willAnswer((inv) -> {
      SecurityContextHolder.getContext()
              .setAuthentication(new TestingAuthenticationToken("username", "password"));
      throw new Exception("oops");
    }).given(this.filter)
            .doFilter(any(ServerHttpExchange.class), any(FilterChain.class));
    assertThatExceptionOfType(Exception.class)
            .isThrownBy(() -> this.fcp.doFilter(requestContext, this.chain));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  // SEC-2027
  @Test
  public void doFilterClearsSecurityContextHolderOnceOnForwards() throws Exception {
    final FilterChain innerChain = mock(FilterChain.class);
    given(this.matcher.matches(any(ServerHttpExchange.class))).willReturn(true);
    willAnswer((inv) -> {
      TestingAuthenticationToken expected = new TestingAuthenticationToken("username", "password");
      SecurityContextHolder.getContext().setAuthentication(expected);
      willAnswer((inv1) -> {
        innerChain.doFilter(requestContext);
        return null;
      }).given(this.filter)
              .doFilter(any(ServerHttpExchange.class), any(FilterChain.class));
      this.fcp.doFilter(requestContext, innerChain);
      assertThat(SecurityContextHolder.getContext().getAuthentication()).isSameAs(expected);
      return null;
    }).given(this.filter)
            .doFilter(any(ServerHttpExchange.class), any(FilterChain.class));
    this.fcp.doFilter(requestContext, this.chain);
    verify(innerChain).doFilter(any(ServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void setRequestRejectedHandlerDoesNotAcceptNull() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.fcp.setRequestRejectedHandler(null));
  }

  @Test
  public void requestRejectedHandlerIsCalledIfFirewallThrowsRequestRejectedException() throws Exception {
    HttpFirewall fw = mock(HttpFirewall.class);
    RequestRejectedHandler rjh = mock(RequestRejectedHandler.class);
    this.fcp.setFirewall(fw);
    this.fcp.setRequestRejectedHandler(rjh);
    RequestRejectedException requestRejectedException = new RequestRejectedException("Contains illegal chars");
    given(fw.getFirewalledContext(requestContext)).willThrow(requestRejectedException);
    this.fcp.doFilter(requestContext, this.chain);
    verify(rjh).handle(eq(this.requestContext), eq((requestRejectedException)));
  }

  @Test
  public void requestRejectedHandlerIsCalledIfFirewallThrowsWrappedRequestRejectedException() throws Exception {
    HttpFirewall fw = mock(HttpFirewall.class);
    RequestRejectedHandler rjh = mock(RequestRejectedHandler.class);
    given(fw.getFirewalledContext(requestContext)).willReturn(new FirewalledHttpExchange(requestContext));

    this.fcp.setFirewall(fw);
    this.fcp.setRequestRejectedHandler(rjh);
    RequestRejectedException requestRejectedException = new RequestRejectedException("Contains illegal chars");
    Exception exception = new Exception(requestRejectedException);
    willThrow(exception).given(this.chain).doFilter(any());
    this.fcp.doFilter(requestContext, this.chain);
    verify(rjh).handle(eq(requestContext), eq(requestRejectedException));
  }

  @Test
  public void doFilterWhenMatchesThenObservationRegistryObserves() throws Exception {
    ObservationHandler<Observation.Context> handler = mock(ObservationHandler.class);
    given(handler.supportsContext(any())).willReturn(true);
    ObservationRegistry registry = ObservationRegistry.create();
    registry.observationConfig().observationHandler(handler);
    given(this.matcher.matches(any())).willReturn(true);
    SecurityFilterChain sec = new DefaultSecurityFilterChain(this.matcher, Collections.singletonList(this.filter));
    FilterChainProxy fcp = new FilterChainProxy(sec);
    fcp.setFilterChainDecorator(new ObservationFilterChainDecorator(registry));
    Filter filter = ObservationFilterChainDecorator.FilterObservation
            .create(Observation.createNotStarted("wrap", registry))
            .wrap(fcp);
    filter.doFilter(requestContext, this.chain);
    ArgumentCaptor<Observation.Context> captor = ArgumentCaptor.forClass(Observation.Context.class);
    verify(handler, times(4)).onStart(captor.capture());
    verify(handler, times(4)).onStop(any());
    Iterator<Observation.Context> contexts = captor.getAllValues().iterator();
    assertThat(contexts.next().getName()).isEqualTo("wrap");
    assertFilterChainObservation(contexts.next(), "before", 1);
    assertThat(contexts.next().getName()).isEqualTo(ObservationFilterChainDecorator.SECURED_OBSERVATION_NAME);
    assertFilterChainObservation(contexts.next(), "after", 1);
  }

  @Test
  void errorRequestInheritsParentObservationFromOriginalExchange() throws Exception {
    ObservationHandler<Observation.Context> handler = mock();
    given(handler.supportsContext(any())).willReturn(true);
    ObservationRegistry registry = ObservationRegistry.create();
    registry.observationConfig().observationHandler(handler);

    given(this.matcher.matches(any())).willReturn(true);
    SecurityFilterChain sec = new DefaultSecurityFilterChain(this.matcher, filter);
    FilterChainProxy fcp = new FilterChainProxy(sec);
    fcp.setFilterChainDecorator(new ObservationFilterChainDecorator(registry));
    Filter initialFilter = ObservationFilterChainDecorator.FilterObservation.create(Observation.createNotStarted("wrap", registry))
            .wrap(fcp);

    MockServerHttpExchange context = get("/").buildContext();
    initialFilter.doFilter(context, this.chain);

    var parentObservation = context.getAttribute(ObservationFilterChainDecorator.ATTRIBUTE);
    assertThat(parentObservation).isNotNull();

    Filter errorRelatedFilter = ObservationFilterChainDecorator.FilterObservation
            .create(Observation.createNotStarted("wrap", registry))
            .wrap(fcp);

    MockServerHttpExchange errorExchange = get("/error").buildContext();
    errorExchange.setAttribute(ObservationFilterChainDecorator.ATTRIBUTE, parentObservation);
    errorRelatedFilter.doFilter(errorExchange, this.chain);
    assertThat(errorExchange.getAttribute(ObservationFilterChainDecorator.ATTRIBUTE))
            .isNotNull().isNotSameAs(parentObservation);

    ArgumentCaptor<Observation.Context> captor = ArgumentCaptor.forClass(Observation.Context.class);
    verify(handler, times(8)).onStart(captor.capture());
    verify(handler, times(8)).onStop(any());
    List<Observation.Context> contexts = captor.getAllValues();

    Observation.Context initialRequestObservationContextBefore = contexts.get(1);
    Observation.Context initialRequestObservationContextAfter = contexts.get(3);
    assertFilterChainObservation(initialRequestObservationContextBefore, "before", 1);
    assertFilterChainObservation(initialRequestObservationContextAfter, "after", 1);

    assertThat(initialRequestObservationContextBefore.getParentObservation()).isNotNull();
    assertThat(initialRequestObservationContextBefore.getParentObservation())
            .isSameAs(initialRequestObservationContextAfter.getParentObservation());

    Observation.Context errorRelatedRequestObservationContextBefore = contexts.get(5);
    Observation.Context errorRelatedRequestObservationContextAfter = contexts.get(7);
    assertFilterChainObservation(errorRelatedRequestObservationContextBefore, "before", 1);
    assertFilterChainObservation(errorRelatedRequestObservationContextAfter, "after", 1);

    assertThat(errorRelatedRequestObservationContextBefore.getParentObservation()).isNotNull();
    assertThat(errorRelatedRequestObservationContextBefore.getParentObservation())
            .isSameAs(initialRequestObservationContextBefore.getParentObservation());
    assertThat(errorRelatedRequestObservationContextAfter.getParentObservation()).isNotNull();
    assertThat(errorRelatedRequestObservationContextAfter.getParentObservation())
            .isSameAs(initialRequestObservationContextBefore.getParentObservation());
  }

  @Test
  public void doFilterWhenMultipleFiltersThenObservationRegistryObserves() throws Exception {
    ObservationHandler<Observation.Context> handler = mock(ObservationHandler.class);
    given(handler.supportsContext(any())).willReturn(true);
    ObservationRegistry registry = ObservationRegistry.create();
    registry.observationConfig().observationHandler(handler);
    given(this.matcher.matches(any())).willReturn(true);
    Filter one = mockFilter();
    Filter two = mockFilter();
    Filter three = mockFilter();
    SecurityFilterChain sec = new DefaultSecurityFilterChain(this.matcher, one, two, three);
    FilterChainProxy fcp = new FilterChainProxy(sec);
    fcp.setFilterChainDecorator(new ObservationFilterChainDecorator(registry));
    Filter filter = ObservationFilterChainDecorator.FilterObservation
            .create(Observation.createNotStarted("wrap", registry))
            .wrap(fcp);
    filter.doFilter(requestContext, this.chain);
    ArgumentCaptor<Observation.Context> captor = ArgumentCaptor.forClass(Observation.Context.class);
    verify(handler, times(4)).onStart(captor.capture());
    verify(handler, times(4)).onStop(any());
    Iterator<Observation.Context> contexts = captor.getAllValues().iterator();
    assertThat(contexts.next().getName()).isEqualTo("wrap");
    assertFilterChainObservation(contexts.next(), "before", 3);
    assertThat(contexts.next().getName()).isEqualTo(ObservationFilterChainDecorator.SECURED_OBSERVATION_NAME);
    assertFilterChainObservation(contexts.next(), "after", 3);
  }

  @Test
  public void doFilterWhenMismatchesThenObservationRegistryObserves() throws Exception {
    ObservationHandler<Observation.Context> handler = mock(ObservationHandler.class);
    given(handler.supportsContext(any())).willReturn(true);
    ObservationRegistry registry = ObservationRegistry.create();
    registry.observationConfig().observationHandler(handler);
    SecurityFilterChain sec = new DefaultSecurityFilterChain(this.matcher, Collections.singletonList(this.filter));
    FilterChainProxy fcp = new FilterChainProxy(sec);
    fcp.setFilterChainDecorator(new ObservationFilterChainDecorator(registry));
    Filter filter = ObservationFilterChainDecorator.FilterObservation
            .create(Observation.createNotStarted("wrap", registry))
            .wrap(fcp);
    filter.doFilter(requestContext, this.chain);
    ArgumentCaptor<Observation.Context> captor = ArgumentCaptor.forClass(Observation.Context.class);
    verify(handler, times(2)).onStart(captor.capture());
    verify(handler, times(2)).onStop(any());
    Iterator<Observation.Context> contexts = captor.getAllValues().iterator();
    assertThat(contexts.next().getName()).isEqualTo("wrap");
    assertThat(contexts.next().getName()).isEqualTo(ObservationFilterChainDecorator.UNSECURED_OBSERVATION_NAME);
  }

  @Test
  public void doFilterWhenFilterExceptionThenObservationRegistryObserves() throws Exception {
    ObservationHandler<Observation.Context> handler = mock(ObservationHandler.class);
    given(handler.supportsContext(any())).willReturn(true);
    ObservationRegistry registry = ObservationRegistry.create();
    registry.observationConfig().observationHandler(handler);
    willThrow(IllegalStateException.class).given(this.filter).doFilter(any(), any());
    given(this.matcher.matches(any())).willReturn(true);
    SecurityFilterChain sec = new DefaultSecurityFilterChain(this.matcher, Collections.singletonList(this.filter));
    FilterChainProxy fcp = new FilterChainProxy(sec);
    fcp.setFilterChainDecorator(new ObservationFilterChainDecorator(registry));
    Filter filter = ObservationFilterChainDecorator.FilterObservation
            .create(Observation.createNotStarted("wrap", registry))
            .wrap(fcp);
    assertThatExceptionOfType(IllegalStateException.class)
            .isThrownBy(() -> filter.doFilter(requestContext, this.chain));
    ArgumentCaptor<Observation.Context> captor = ArgumentCaptor.forClass(Observation.Context.class);
    verify(handler, times(2)).onStart(captor.capture());
    verify(handler, times(2)).onStop(any());
    verify(handler, atLeastOnce()).onError(any());
    Iterator<Observation.Context> contexts = captor.getAllValues().iterator();
    assertThat(contexts.next().getName()).isEqualTo("wrap");
    assertFilterChainObservation(contexts.next(), "before", 1);
  }

  @Test
  public void doFilterWhenExceptionWithMultipleFiltersThenObservationRegistryObserves() throws Exception {
    ObservationHandler<Observation.Context> handler = mock(ObservationHandler.class);
    given(handler.supportsContext(any())).willReturn(true);
    ObservationRegistry registry = ObservationRegistry.create();
    registry.observationConfig().observationHandler(handler);
    given(this.matcher.matches(any())).willReturn(true);
    Filter one = mockFilter();
    Filter two = mock(Filter.class);
    willThrow(IllegalStateException.class).given(two).doFilter(any(), any());
    Filter three = mockFilter();
    SecurityFilterChain sec = new DefaultSecurityFilterChain(this.matcher, one, two, three);
    FilterChainProxy fcp = new FilterChainProxy(sec);
    fcp.setFilterChainDecorator(new ObservationFilterChainDecorator(registry));
    Filter filter = ObservationFilterChainDecorator.FilterObservation
            .create(Observation.createNotStarted("wrap", registry))
            .wrap(fcp);
    assertThatExceptionOfType(IllegalStateException.class)
            .isThrownBy(() -> filter.doFilter(requestContext, this.chain));
    ArgumentCaptor<Observation.Context> captor = ArgumentCaptor.forClass(Observation.Context.class);
    verify(handler, times(2)).onStart(captor.capture());
    verify(handler, times(2)).onStop(any());
    Iterator<Observation.Context> contexts = captor.getAllValues().iterator();
    assertThat(contexts.next().getName()).isEqualTo("wrap");
    assertFilterChainObservation(contexts.next(), "before", 2);
  }

  @Test
  public void doFilterWhenOneFilterDoesNotProceedThenObservationRegistryObserves() throws Exception {
    ObservationHandler<Observation.Context> handler = mock(ObservationHandler.class);
    given(handler.supportsContext(any())).willReturn(true);
    ObservationRegistry registry = ObservationRegistry.create();
    registry.observationConfig().observationHandler(handler);
    given(this.matcher.matches(any())).willReturn(true);
    Filter one = mockFilter();
    Filter two = mock(Filter.class);
    Filter three = mockFilter();
    SecurityFilterChain sec = new DefaultSecurityFilterChain(this.matcher, one, two, three);
    FilterChainProxy fcp = new FilterChainProxy(sec);
    fcp.setFilterChainDecorator(new ObservationFilterChainDecorator(registry));
    Filter filter = ObservationFilterChainDecorator.FilterObservation
            .create(Observation.createNotStarted("wrap", registry))
            .wrap(fcp);
    filter.doFilter(requestContext, this.chain);
    ArgumentCaptor<Observation.Context> captor = ArgumentCaptor.forClass(Observation.Context.class);
    verify(handler, times(3)).onStart(captor.capture());
    verify(handler, times(3)).onStop(any());
    Iterator<Observation.Context> contexts = captor.getAllValues().iterator();
    assertThat(contexts.next().getName()).isEqualTo("wrap");
    assertFilterChainObservation(contexts.next(), "before", 2);
    assertFilterChainObservation(contexts.next(), "after", 3);
  }

  static void assertFilterChainObservation(Observation.Context context, String filterSection, int chainPosition) {
    assertThat(context).isInstanceOf(ObservationFilterChainDecorator.FilterChainObservationContext.class);
    ObservationFilterChainDecorator.FilterChainObservationContext filterChainObservationContext = (ObservationFilterChainDecorator.FilterChainObservationContext) context;
    assertThat(context.getName())
            .isEqualTo(ObservationFilterChainDecorator.FilterChainObservationConvention.CHAIN_OBSERVATION_NAME);
    assertThat(context.getContextualName()).endsWith(filterSection);
    assertThat(filterChainObservationContext.getChainPosition()).isEqualTo(chainPosition);
  }

  static Filter mockFilter() throws Exception {
    Filter filter = mock(Filter.class);
    willAnswer((invocation) -> {
      ServerHttpExchange request = invocation.getArgument(0, ServerHttpExchange.class);
      FilterChain chain = invocation.getArgument(1, FilterChain.class);
      chain.doFilter(request);
      return null;
    }).given(filter).doFilter(any(), any());
    return filter;
  }

  private static class MockFilter implements Filter {

    @Override
    public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
      chain.doFilter(request);
    }

  }

}
