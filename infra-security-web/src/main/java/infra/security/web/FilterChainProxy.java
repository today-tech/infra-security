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

package infra.security.web;

import org.jspecify.annotations.Nullable;

import java.util.Collections;
import java.util.List;

import infra.beans.factory.InitializingBean;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.web.firewall.HttpFirewall;
import infra.security.web.firewall.HttpStatusRequestRejectedHandler;
import infra.security.web.firewall.RequestRejectedException;
import infra.security.web.firewall.RequestRejectedHandler;
import infra.security.web.firewall.StrictHttpFirewall;
import infra.security.web.util.ThrowableAnalyzer;
import infra.security.web.util.UrlUtils;
import infra.util.Assert;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.DelegatingFilterProxy;

import static infra.http.HttpMethod.GET;

/**
 * Delegates {@code Filter} requests to a list of Infra-managed filter beans. As of
 * version 2.0, you shouldn't need to explicitly configure a {@code FilterChainProxy} bean
 * in your application context unless you need very fine control over the filter chain
 * contents.
 *
 * <h2>Configuration</h2>
 * <p>
 * The names "filter1", "filter2", "filter3" should be the bean names of {@code Filter}
 * instances defined in the application context. The order of the names defines the order
 * in which the filters will be applied. As shown above, use of the value "none" for the
 * "filters" can be used to exclude a request pattern from the security filter chain
 * entirely. Please consult the security namespace schema file for a full list of
 * available configuration options.
 *
 * <h2>Request Handling</h2>
 * <p>
 * Each possible pattern that the {@code FilterChainProxy} should service must be entered.
 * The first match for a given request will be used to define all of the {@code Filter}s
 * that apply to that request. This means you must put most specific matches at the top of
 * the list, and ensure all {@code Filter}s that should apply for a given matcher are
 * entered against the respective entry. The {@code FilterChainProxy} will not iterate
 * through the remainder of the map entries to locate additional {@code Filter}s.
 * <p>
 * {@code FilterChainProxy} respects normal handling of {@code Filter}s that elect not to
 * call
 * {@link Filter#doFilter(ServerHttpExchange, FilterChain)}
 * , in that the remainder of the original or {@code FilterChainProxy}-declared filter
 * chain will not be called.
 *
 * <h3>Request Firewalling</h3>
 *
 * An {@link HttpFirewall} instance is used to validate incoming requests and create a
 * wrapped request which provides consistent path values for matching against. See
 * {@link StrictHttpFirewall}, for more information on the type of attacks which the
 * default implementation protects against. A custom implementation can be injected to
 * provide stricter control over the request contents or if an application needs to
 * support certain types of request which are rejected by default.
 * <p>
 * Note that this means that you must use the INFRA Security filters in combination with
 * a {@code FilterChainProxy} if you want this protection.
 * <p>
 * {@code FilterChainProxy} will use the firewall instance to obtain both request and
 * response objects which will be fed down the filter chain, so it is also possible to use
 * this functionality to control the functionality of the response. When the request has
 * passed through the security filter chain, the {@code reset} method will be called.
 * <p>
 * Since this additional wrapping functionality is performed by the
 * {@code FilterChainProxy}, we don't recommend that you use multiple instances in the
 * same filter chain. It shouldn't be considered purely as a utility for wrapping filter
 * beans in a single {@code Filter} instance.
 *
 * <h2>Filter Lifecycle</h2>
 * <p>
 * Note the {@code Filter} lifecycle mismatch between the web container and IoC
 * container. As described in the {@link DelegatingFilterProxy} Javadocs, we recommend you
 * allow the IoC container to manage the lifecycle instead of the web container.
 * {@code FilterChainProxy} does not invoke the standard filter lifecycle methods on any
 * filter beans that you add to the application context.
 *
 * @author Carlos Sanchez
 * @author Ben Alex
 * @author Luke Taylor
 * @author Rob Winch
 */
public class FilterChainProxy implements Filter, InitializingBean {

  private static final Logger logger = LoggerFactory.getLogger(FilterChainProxy.class);

  private static final String FILTER_APPLIED = FilterChainProxy.class.getName().concat(".APPLIED");

  private final List<SecurityFilterChain> filterChains;

  private final ThrowableAnalyzer throwableAnalyzer = new ThrowableAnalyzer();

  private HttpFirewall firewall = new StrictHttpFirewall();

  private FilterChainValidator filterChainValidator = new NullFilterChainValidator();

  private RequestRejectedHandler requestRejectedHandler = new HttpStatusRequestRejectedHandler();

  private FilterChainDecorator filterChainDecorator = new VirtualFilterChainDecorator();

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  public FilterChainProxy() {
    this(Collections.emptyList());
  }

  public FilterChainProxy(SecurityFilterChain chain) {
    this(List.of(chain));
  }

  public FilterChainProxy(List<SecurityFilterChain> filterChains) {
    Assert.notNull(filterChains, "filterChains is required");
    this.filterChains = filterChains;
  }

  @Override
  public void afterPropertiesSet() {
    this.filterChainValidator.validate(this);
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    boolean clearContext = request.getAttribute(FILTER_APPLIED) == null;
    if (!clearContext) {
      doFilterInternal(request, chain);
      return;
    }
    try {
      request.setAttribute(FILTER_APPLIED, Boolean.TRUE);
      doFilterInternal(request, chain);
    }
    catch (Exception ex) {
      Throwable[] causeChain = this.throwableAnalyzer.determineCauseChain(ex);
      Throwable requestRejectedException = this.throwableAnalyzer.getFirstThrowableOfType(RequestRejectedException.class, causeChain);
      if (!(requestRejectedException instanceof RequestRejectedException)) {
        throw ex;
      }
      this.requestRejectedHandler.handle(request, (RequestRejectedException) requestRejectedException);
    }
    finally {
      this.securityContextHolderStrategy.clearContext();
      request.removeAttribute(FILTER_APPLIED);
    }
  }

  private void doFilterInternal(ServerHttpExchange request, FilterChain chain) throws Exception {
    ServerHttpExchange firewallRequest = this.firewall.getFirewalledContext(request);
    List<Filter> filters = getFilters(firewallRequest);
    if (filters == null || filters.isEmpty()) {
      if (logger.isTraceEnabled()) {
        logger.trace("No security for {}", requestLine(firewallRequest));
      }
      firewallRequest.reset();
      this.filterChainDecorator.decorate(chain).doFilter(firewallRequest);
      return;
    }
    if (logger.isDebugEnabled()) {
      logger.debug("Securing {}", requestLine(firewallRequest));
    }
    FilterChain reset = (req) -> {
      if (logger.isDebugEnabled()) {
        logger.debug("Secured {}", requestLine(firewallRequest));
      }
      // Deactivate path stripping as we exit the security filter chain
      firewallRequest.reset();
      chain.doFilter(req);
    };
    this.filterChainDecorator.decorate(reset, filters)
            .doFilter(firewallRequest);
  }

  /**
   * Returns the first filter chain matching the supplied URL.
   *
   * @param request the request to match
   * @return an ordered array of Filters defining the filter chain
   */
  private @Nullable List<Filter> getFilters(ServerHttpExchange request) {
    int count = 0;
    for (SecurityFilterChain chain : this.filterChains) {
      if (logger.isTraceEnabled()) {
        logger.trace("Trying to match request against {} ({}/{})", chain, ++count, this.filterChains.size());
      }
      if (chain.matches(request)) {
        return chain.getFilters();
      }
    }
    return null;
  }

  /**
   * Convenience method, mainly for testing.
   * <p>
   * Attempt to find the matching filter chain based on the given {@code url}. Note that
   * the URI is often not enough information and this method should be used with
   * caution. Instead, consider using INFRA Security's testing support that mocks a
   * full HTTP request.
   *
   * @param url the URL
   * @return matching filter list
   */
  public @Nullable List<Filter> getFilters(String url) {
    ServerHttpExchange transformed = new FilterInvocation(url, GET).context();
    return getFilters(this.firewall.getFirewalledContext(transformed));
  }

  /**
   * @return the list of {@code SecurityFilterChain}s which will be matched against and
   * applied to incoming requests.
   */
  public List<SecurityFilterChain> getFilterChains() {
    return Collections.unmodifiableList(this.filterChains);
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
   * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
   *
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

  /**
   * Used (internally) to specify a validation strategy for the filters in each
   * configured chain.
   *
   * @param filterChainValidator the validator instance which will be invoked on during
   * initialization to check the {@code FilterChainProxy} instance.
   */
  public void setFilterChainValidator(FilterChainValidator filterChainValidator) {
    this.filterChainValidator = filterChainValidator;
  }

  /**
   * Used to decorate the original {@link FilterChain} for each request
   *
   * <p>
   * By default, this decorates the filter chain with a {@link VirtualFilterChain} that
   * iterates through security filters and then delegates to the original chain
   *
   * @param filterChainDecorator the strategy for constructing the filter chain
   */
  public void setFilterChainDecorator(FilterChainDecorator filterChainDecorator) {
    Assert.notNull(filterChainDecorator, "filterChainDecorator is required");
    this.filterChainDecorator = filterChainDecorator;
  }

  /**
   * Sets the "firewall" implementation which will be used to validate and wrap (or
   * potentially reject) the incoming requests. The default implementation should be
   * satisfactory for most requirements.
   */
  public void setFirewall(HttpFirewall firewall) {
    this.firewall = firewall;
  }

  /**
   * Sets the {@link RequestRejectedHandler} to be used for requests rejected by the
   * firewall.
   *
   * @param requestRejectedHandler the {@link RequestRejectedHandler}
   */
  public void setRequestRejectedHandler(RequestRejectedHandler requestRejectedHandler) {
    Assert.notNull(requestRejectedHandler, "requestRejectedHandler is required");
    this.requestRejectedHandler = requestRejectedHandler;
  }

  @Override
  public String toString() {
    return "FilterChainProxy[Filter Chains: %s]".formatted(this.filterChains);
  }

  private static String requestLine(ServerHttpExchange request) {
    return request.getMethod() + " " + UrlUtils.buildRequestUrl(request);
  }

  /**
   * Internal {@code FilterChain} implementation that is used to pass a request through
   * the additional internal list of filters which match the request.
   */
  private static final class VirtualFilterChain implements FilterChain {

    private final FilterChain originalChain;

    private final List<Filter> additionalFilters;

    private final int size;

    private int currentPosition = 0;

    private VirtualFilterChain(FilterChain chain, List<Filter> additionalFilters) {
      this.originalChain = chain;
      this.additionalFilters = additionalFilters;
      this.size = additionalFilters.size();
    }

    @Override
    public void doFilter(ServerHttpExchange request) throws Exception {
      if (this.currentPosition == this.size) {
        this.originalChain.doFilter(request);
        return;
      }
      this.currentPosition++;
      Filter nextFilter = this.additionalFilters.get(this.currentPosition - 1);
      if (logger.isTraceEnabled()) {
        String name = nextFilter.getClass().getSimpleName();
        logger.trace("Invoking {} ({}/{})", name, this.currentPosition, this.size);
      }
      nextFilter.doFilter(request, this);
    }

  }

  public interface FilterChainValidator {

    void validate(FilterChainProxy filterChainProxy);

  }

  private static class NullFilterChainValidator implements FilterChainValidator {

    @Override
    public void validate(FilterChainProxy filterChainProxy) {
    }

  }

  /**
   * A strategy for decorating the provided filter chain with one that accounts for the
   * {@link SecurityFilterChain} for a given request.
   *
   * @author Josh Cummings
   */
  public interface FilterChainDecorator {

    /**
     * Provide a new {@link FilterChain} that accounts for needed security
     * considerations when there are no security filters.
     *
     * @param original the original {@link FilterChain}
     * @return a security-enabled {@link FilterChain}
     */
    default FilterChain decorate(FilterChain original) {
      return decorate(original, Collections.emptyList());
    }

    /**
     * Provide a new {@link FilterChain} that accounts for the provided filters as
     * well as the original filter chain.
     *
     * @param original the original {@link FilterChain}
     * @param filters the security filters
     * @return a security-enabled {@link FilterChain} that includes the provided
     * filters
     */
    FilterChain decorate(FilterChain original, List<Filter> filters);

  }

  /**
   * A {@link FilterChainDecorator} that uses the {@link VirtualFilterChain}
   *
   * @author Josh Cummings
   */
  public static final class VirtualFilterChainDecorator implements FilterChainDecorator {

    /**
     * {@inheritDoc}
     */
    @Override
    public FilterChain decorate(FilterChain original) {
      return original;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public FilterChain decorate(FilterChain original, List<Filter> filters) {
      return new VirtualFilterChain(original, filters);
    }

  }

}
