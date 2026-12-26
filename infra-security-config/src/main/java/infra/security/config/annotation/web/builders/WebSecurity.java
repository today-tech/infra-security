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

package infra.security.config.annotation.web.builders;

import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

import infra.beans.BeansException;
import infra.beans.factory.NoSuchBeanDefinitionException;
import infra.beans.factory.ObjectProvider;
import infra.context.ApplicationContext;
import infra.context.ApplicationContextAware;
import infra.core.ResolvableType;
import infra.expression.EvaluationContext;
import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.access.PermissionEvaluator;
import infra.security.access.expression.AbstractSecurityExpressionHandler;
import infra.security.access.expression.SecurityExpressionHandler;
import infra.security.access.expression.SecurityExpressionOperations;
import infra.security.access.hierarchicalroles.RoleHierarchy;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.SingleResultAuthorizationManager;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.AbstractConfiguredSecurityBuilder;
import infra.security.config.annotation.SecurityBuilder;
import infra.security.config.annotation.web.AbstractRequestMatcherRegistry;
import infra.security.config.annotation.web.WebSecurityConfigurer;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.annotation.web.configuration.WebSecurityConfiguration;
import infra.security.config.annotation.web.configuration.WebSecurityCustomizer;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContext;
import infra.security.web.DefaultSecurityFilterChain;
import infra.security.web.FilterChainProxy;
import infra.security.web.FilterChainProxy.FilterChainDecorator;
import infra.security.web.FilterInvocation;
import infra.security.web.SecurityFilterChain;
import infra.security.web.access.AuthorizationManagerWebInvocationPrivilegeEvaluator;
import infra.security.web.access.AuthorizationManagerWebInvocationPrivilegeEvaluator.HttpContextTransformer;
import infra.security.web.access.RequestMatcherDelegatingWebInvocationPrivilegeEvaluator;
import infra.security.web.access.WebInvocationPrivilegeEvaluator;
import infra.security.web.access.expression.DefaultHttpSecurityExpressionHandler;
import infra.security.web.access.intercept.AuthorizationFilter;
import infra.security.web.access.intercept.RequestAuthorizationContext;
import infra.security.web.access.intercept.RequestMatcherDelegatingAuthorizationManager;
import infra.security.web.debug.DebugFilter;
import infra.security.web.firewall.CompositeRequestRejectedHandler;
import infra.security.web.firewall.HttpFirewall;
import infra.security.web.firewall.HttpStatusRequestRejectedHandler;
import infra.security.web.firewall.ObservationMarkingRequestRejectedHandler;
import infra.security.web.firewall.RequestRejectedException;
import infra.security.web.firewall.RequestRejectedHandler;
import infra.security.web.firewall.StrictHttpFirewall;
import infra.security.web.util.matcher.AnyRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.security.web.util.matcher.RequestMatcherEntry;
import infra.web.Filter;
import infra.web.ServerHttpExchange;
import infra.web.filter.DelegatingFilterProxy;
import io.micrometer.observation.ObservationRegistry;

/**
 * <p>
 * The {@link WebSecurity} is created by {@link WebSecurityConfiguration} to create the
 * {@link FilterChainProxy} known as the INFRA Security Filter Chain
 * (infraSecurityFilterChain). The infraSecurityFilterChain is the {@link Filter} that
 * the {@link DelegatingFilterProxy} delegates to.
 * </p>
 *
 * <p>
 * Customizations to the {@link WebSecurity} can be made by creating a
 * {@link WebSecurityConfigurer} or exposing a {@link WebSecurityCustomizer} bean.
 * </p>
 *
 * @author Rob Winch
 * @author Evgeniy Cheban
 * @see EnableWebSecurity
 * @see WebSecurityConfiguration
 */
public final class WebSecurity extends AbstractConfiguredSecurityBuilder<Filter, WebSecurity>
        implements SecurityBuilder<Filter>, ApplicationContextAware {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private final List<RequestMatcher> ignoredRequests = new ArrayList<>();

  private final List<SecurityBuilder<? extends SecurityFilterChain>> securityFilterChainBuilders = new ArrayList<>();

  private IgnoredRequestConfigurer ignoredRequestRegistry;

  private HttpFirewall httpFirewall;

  private RequestRejectedHandler requestRejectedHandler;

  private boolean debugEnabled;

  private WebInvocationPrivilegeEvaluator privilegeEvaluator;

  private ObservationRegistry observationRegistry = ObservationRegistry.NOOP;

  private ObjectPostProcessor<FilterChainDecorator> filterChainDecoratorPostProcessor = ObjectPostProcessor
          .identity();

  private @Nullable HttpContextTransformer privilegeEvaluatorRequestTransformer;

  private DefaultHttpSecurityExpressionHandler defaultExpressionHandler = new DefaultHttpSecurityExpressionHandler();

  private SecurityExpressionHandler<FilterInvocation> expressionHandler = new SecurityExpressionHandlerAdapter(
          this.defaultExpressionHandler);

  private Runnable postBuildAction = () -> {
  };

  /**
   * Creates a new instance
   *
   * @param objectPostProcessor the {@link ObjectPostProcessor} to use
   * @see WebSecurityConfiguration
   */
  public WebSecurity(ObjectPostProcessor<Object> objectPostProcessor) {
    super(objectPostProcessor);
  }

  /**
   * <p>
   * Allows adding {@link RequestMatcher} instances that INFRA Security should ignore.
   * Web Security provided by INFRA Security (including the {@link SecurityContext})
   * will not be available on {@link ServerHttpExchange} that match. Typically the
   * requests that are registered should be that of only static resources. For requests
   * that are dynamic, consider mapping the request to allow all users instead.
   * </p>
   *
   * Example Usage:
   *
   * <pre>
   * webSecurityBuilder.ignoring()
   * // ignore all URLs that start with /resources/ or /static/
   * 		.requestMatchers(&quot;/resources/**&quot;, &quot;/static/**&quot;);
   * </pre>
   *
   * Alternatively this will accomplish the same result:
   *
   * <pre>
   * webSecurityBuilder.ignoring()
   * // ignore all URLs that start with /resources/ or /static/
   * 		.requestMatchers(&quot;/resources/**&quot;).requestMatchers(&quot;/static/**&quot;);
   * </pre>
   *
   * Multiple invocations of ignoring() are also additive, so the following is also
   * equivalent to the previous two examples:
   *
   * <pre>
   * webSecurityBuilder.ignoring()
   * // ignore all URLs that start with /resources/
   * 		.requestMatchers(&quot;/resources/**&quot;);
   * webSecurityBuilder.ignoring()
   * // ignore all URLs that start with /static/
   * 		.requestMatchers(&quot;/static/**&quot;);
   * // now both URLs that start with /resources/ and /static/ will be ignored
   * </pre>
   *
   * @return the {@link IgnoredRequestConfigurer} to use for registering request that
   * should be ignored
   */
  public IgnoredRequestConfigurer ignoring() {
    return this.ignoredRequestRegistry;
  }

  /**
   * Allows customizing the {@link HttpFirewall}. The default is
   * {@link StrictHttpFirewall}.
   *
   * @param httpFirewall the custom {@link HttpFirewall}
   * @return the {@link WebSecurity} for further customizations
   */
  public WebSecurity httpFirewall(HttpFirewall httpFirewall) {
    this.httpFirewall = httpFirewall;
    return this;
  }

  /**
   * Controls debugging support for INFRA Security.
   *
   * @param debugEnabled if true, enables debug support with INFRA Security. Default is
   * false.
   * @return the {@link WebSecurity} for further customization.
   * @see EnableWebSecurity#debug()
   */
  public WebSecurity debug(boolean debugEnabled) {
    this.debugEnabled = debugEnabled;
    return this;
  }

  /**
   * <p>
   * Adds builders to create {@link SecurityFilterChain} instances.
   * </p>
   *
   * <p>
   * Typically this method is invoked automatically within the framework from
   * {@link WebSecurityConfiguration#infraSecurityFilterChain(ObjectProvider)}
   * </p>
   *
   * @param securityFilterChainBuilder the builder to use to create the
   * {@link SecurityFilterChain} instances
   * @return the {@link WebSecurity} for further customizations
   */
  public WebSecurity addSecurityFilterChainBuilder(SecurityBuilder<? extends SecurityFilterChain> securityFilterChainBuilder) {
    this.securityFilterChainBuilders.add(securityFilterChainBuilder);
    return this;
  }

  /**
   * Set the {@link WebInvocationPrivilegeEvaluator} to be used. If this is not
   * specified, then a {@link AuthorizationManagerWebInvocationPrivilegeEvaluator} will
   * be created based on the list of {@link SecurityFilterChain}.
   *
   * @param privilegeEvaluator the {@link WebInvocationPrivilegeEvaluator} to use
   * @return the {@link WebSecurity} for further customizations
   */
  public WebSecurity privilegeEvaluator(WebInvocationPrivilegeEvaluator privilegeEvaluator) {
    this.privilegeEvaluator = privilegeEvaluator;
    return this;
  }

  /**
   * Set the {@link SecurityExpressionHandler} to be used. If this is not specified,
   * then a {@link DefaultHttpSecurityExpressionHandler} will be used.
   *
   * @param expressionHandler the {@link SecurityExpressionHandler} to use
   * @return the {@link WebSecurity} for further customizations
   */
  public WebSecurity expressionHandler(SecurityExpressionHandler<FilterInvocation> expressionHandler) {
    Assert.notNull(expressionHandler, "expressionHandler is required");
    this.expressionHandler = expressionHandler;
    return this;
  }

  /**
   * Gets the {@link SecurityExpressionHandler} to be used.
   *
   * @return the {@link SecurityExpressionHandler} for further customizations
   */
  public SecurityExpressionHandler<FilterInvocation> getExpressionHandler() {
    return this.expressionHandler;
  }

  /**
   * Gets the {@link WebInvocationPrivilegeEvaluator} to be used.
   *
   * @return the {@link WebInvocationPrivilegeEvaluator} for further customizations
   */
  public WebInvocationPrivilegeEvaluator getPrivilegeEvaluator() {
    return this.privilegeEvaluator;
  }

  /**
   * Executes the Runnable immediately after the build takes place
   *
   * @return the {@link WebSecurity} for further customizations
   */
  public WebSecurity postBuildAction(Runnable postBuildAction) {
    this.postBuildAction = postBuildAction;
    return this;
  }

  /**
   * Sets the handler to handle
   * {@link RequestRejectedException}
   *
   * @return the {@link WebSecurity} for further customizations
   */
  public WebSecurity requestRejectedHandler(RequestRejectedHandler requestRejectedHandler) {
    Assert.notNull(requestRejectedHandler, "requestRejectedHandler is required");
    this.requestRejectedHandler = requestRejectedHandler;
    return this;
  }

  @Override
  protected Filter performBuild() {
    Assert.state(!this.securityFilterChainBuilders.isEmpty(),
            () -> "At least one SecurityBuilder<? extends SecurityFilterChain> needs to be specified. "
                    + "Typically this is done by exposing a SecurityFilterChain bean. "
                    + "More advanced users can invoke " + WebSecurity.class.getSimpleName()
                    + ".addSecurityFilterChainBuilder directly");
    int chainSize = this.ignoredRequests.size() + this.securityFilterChainBuilders.size();
    List<SecurityFilterChain> securityFilterChains = new ArrayList<>(chainSize);
    RequestMatcherDelegatingAuthorizationManager.Builder builder = RequestMatcherDelegatingAuthorizationManager
            .builder();
    boolean mappings = false;
    for (RequestMatcher ignoredRequest : this.ignoredRequests) {
      WebSecurity.this.logger.warn("You are asking INFRA Security to ignore " + ignoredRequest
              + ". This is not recommended -- please use permitAll via HttpSecurity#authorizeHttpRequests instead.");
      SecurityFilterChain securityFilterChain = new DefaultSecurityFilterChain(ignoredRequest);
      securityFilterChains.add(securityFilterChain);
      builder.add(ignoredRequest, SingleResultAuthorizationManager.permitAll());
      mappings = true;
    }
    for (SecurityBuilder<? extends SecurityFilterChain> securityFilterChainBuilder : this.securityFilterChainBuilders) {
      SecurityFilterChain securityFilterChain = securityFilterChainBuilder.build();
      securityFilterChains.add(securityFilterChain);
      mappings = addAuthorizationManager(securityFilterChain, builder) || mappings;
    }
    if (this.privilegeEvaluator == null) {
      AuthorizationManager<ServerHttpExchange> authorizationManager = mappings ? builder.build()
              : SingleResultAuthorizationManager.permitAll();
      AuthorizationManagerWebInvocationPrivilegeEvaluator privilegeEvaluator = new AuthorizationManagerWebInvocationPrivilegeEvaluator(
              authorizationManager);
      if (this.privilegeEvaluatorRequestTransformer != null) {
        privilegeEvaluator.setRequestTransformer(this.privilegeEvaluatorRequestTransformer);
      }
      this.privilegeEvaluator = new RequestMatcherDelegatingWebInvocationPrivilegeEvaluator(
              List.of(new RequestMatcherEntry<>(AnyRequestMatcher.INSTANCE, List.of(privilegeEvaluator))));
    }
    FilterChainProxy filterChainProxy = new FilterChainProxy(securityFilterChains);
    if (this.httpFirewall != null) {
      filterChainProxy.setFirewall(this.httpFirewall);
    }
    if (this.requestRejectedHandler != null) {
      filterChainProxy.setRequestRejectedHandler(this.requestRejectedHandler);
    }
    else if (!this.observationRegistry.isNoop()) {
      CompositeRequestRejectedHandler requestRejectedHandler = new CompositeRequestRejectedHandler(
              new ObservationMarkingRequestRejectedHandler(this.observationRegistry),
              new HttpStatusRequestRejectedHandler());
      filterChainProxy.setRequestRejectedHandler(requestRejectedHandler);
    }
    filterChainProxy.setFilterChainValidator(new WebSecurityFilterChainValidator());
    filterChainProxy.setFilterChainDecorator(getFilterChainDecorator());
    filterChainProxy.afterPropertiesSet();

    Filter result = filterChainProxy;
    if (this.debugEnabled) {
      this.logger.warn("\n\n" + "********************************************************************\n"
              + "**********        Security debugging is enabled.       *************\n"
              + "**********    This may include sensitive information.  *************\n"
              + "**********      Do not use in a production system!     *************\n"
              + "********************************************************************\n\n");
      result = new DebugFilter(filterChainProxy);
    }

    this.postBuildAction.run();
    return result;
  }

  private boolean addAuthorizationManager(SecurityFilterChain securityFilterChain,
          RequestMatcherDelegatingAuthorizationManager.Builder builder) {
    boolean mappings = false;
    for (Filter filter : securityFilterChain.getFilters()) {
      if (filter instanceof AuthorizationFilter authorization) {
        AuthorizationManager<ServerHttpExchange> authorizationManager = authorization.getAuthorizationManager();
        builder.add(securityFilterChain::matches, (authentication, context) -> authorizationManager.authorize(authentication, context.getRequest()));
        mappings = true;
      }
    }
    return mappings;
  }

  @Override
  public void setApplicationContext(ApplicationContext applicationContext) throws BeansException {
    this.defaultExpressionHandler.setApplicationContext(applicationContext);
    try {
      this.defaultExpressionHandler.setRoleHierarchy(applicationContext.getBean(RoleHierarchy.class));
    }
    catch (NoSuchBeanDefinitionException ex) {
    }
    try {
      this.defaultExpressionHandler.setPermissionEvaluator(applicationContext.getBean(PermissionEvaluator.class));
    }
    catch (NoSuchBeanDefinitionException ex) {
    }
    this.ignoredRequestRegistry = new IgnoredRequestConfigurer(applicationContext);
    try {
      this.httpFirewall = applicationContext.getBean(HttpFirewall.class);
    }
    catch (NoSuchBeanDefinitionException ex) {
    }
    try {
      this.requestRejectedHandler = applicationContext.getBean(RequestRejectedHandler.class);
    }
    catch (NoSuchBeanDefinitionException ex) {
    }
    try {
      this.observationRegistry = applicationContext.getBean(ObservationRegistry.class);
    }
    catch (NoSuchBeanDefinitionException ex) {
    }
    ResolvableType type = ResolvableType.forClassWithGenerics(ObjectPostProcessor.class,
            FilterChainDecorator.class);
    ObjectProvider<ObjectPostProcessor<FilterChainDecorator>> postProcessor = applicationContext
            .getBeanProvider(type);
    this.filterChainDecoratorPostProcessor = postProcessor.getIfUnique(ObjectPostProcessor::identity);
    Class<HttpContextTransformer> requestTransformerClass = HttpContextTransformer.class;
    this.privilegeEvaluatorRequestTransformer = applicationContext.getBeanProvider(requestTransformerClass).getIfUnique();
  }

  FilterChainDecorator getFilterChainDecorator() {
    return this.filterChainDecoratorPostProcessor.postProcess(new FilterChainProxy.VirtualFilterChainDecorator());
  }

  /**
   * Allows registering {@link RequestMatcher} instances that should be ignored by
   * INFRA Security.
   *
   * @author Rob Winch
   */
  public class IgnoredRequestConfigurer extends AbstractRequestMatcherRegistry<IgnoredRequestConfigurer> {

    IgnoredRequestConfigurer(ApplicationContext context) {
      setApplicationContext(context);
    }

    @Override
    protected IgnoredRequestConfigurer chainRequestMatchers(List<RequestMatcher> requestMatchers) {
      WebSecurity.this.ignoredRequests.addAll(requestMatchers);
      return this;
    }

    /**
     * Returns the {@link WebSecurity} to be returned for chaining.
     */
    public WebSecurity and() {
      return WebSecurity.this;
    }

  }

  @NullMarked
  private static final class SecurityExpressionHandlerAdapter
          extends AbstractSecurityExpressionHandler<FilterInvocation> {

    private final AbstractSecurityExpressionHandler<RequestAuthorizationContext> delegate;

    private SecurityExpressionHandlerAdapter(
            AbstractSecurityExpressionHandler<RequestAuthorizationContext> delegate) {
      this.delegate = delegate;
    }

    @Override
    public EvaluationContext createEvaluationContext(Supplier<? extends @Nullable Authentication> authentication,
            FilterInvocation invocation) {
      RequestAuthorizationContext context = new RequestAuthorizationContext(invocation.context());
      return this.delegate.createEvaluationContext(authentication, context);
    }

    @Override
    protected SecurityExpressionOperations createSecurityExpressionRoot(@Nullable Authentication authentication,
            FilterInvocation invocation) {
      RequestAuthorizationContext context = new RequestAuthorizationContext(invocation.context());
      Object operations = this.delegate.createEvaluationContext(authentication, context)
              .getRootObject()
              .getValue();
      Assert.isInstanceOf(SecurityExpressionOperations.class, operations,
              "createEvaluationContext must have a SecurityExpressionOperations instance as its root");
      return (SecurityExpressionOperations) operations;
    }

    @Override
    public void setApplicationContext(ApplicationContext context) {
      this.delegate.setApplicationContext(context);
      super.setApplicationContext(context);
    }

    @Override
    public void setPermissionEvaluator(PermissionEvaluator permissionEvaluator) {
      this.delegate.setPermissionEvaluator(permissionEvaluator);
      super.setPermissionEvaluator(permissionEvaluator);
    }

    @Override
    public void setRoleHierarchy(@Nullable RoleHierarchy roleHierarchy) {
      this.delegate.setRoleHierarchy(roleHierarchy);
      super.setRoleHierarchy(roleHierarchy);
    }

  }

}
