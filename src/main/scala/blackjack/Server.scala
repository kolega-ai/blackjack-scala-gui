package blackjack

import akka.actor.Address
import akka.actor.typed.receptionist.{Receptionist, ServiceKey}
import akka.actor.typed.scaladsl.Behaviors
import akka.actor.typed.scaladsl.adapter._
import akka.actor.typed.{ActorRef, ActorSystem, Behavior}
import akka.cluster.ClusterEvent.{ReachabilityEvent, ReachableMember, UnreachableMember}
import akka.cluster.typed._
import akka.management.cluster.bootstrap.ClusterBootstrap
import akka.management.scaladsl.AkkaManagement
import blackjack.model.User
import blackjack.protocol.JsonSerializable
import blackjack.security._
import com.typesafe.config.ConfigFactory
import scalafx.collections.ObservableHashSet
import scala.concurrent.duration._

object Server {
  sealed trait Command extends JsonSerializable
  
  // Authentication commands
  case class Register(request: RegisterRequest, from: ActorRef[Client.Command]) extends Command
  case class Login(request: LoginRequest, from: ActorRef[Client.Command]) extends Command  
  case class ChallengeResponseReceived(response: ChallengeResponse, from: ActorRef[Client.Command]) extends Command
  case class Logout(request: LogoutRequest, from: ActorRef[Client.Command]) extends Command
  
  // Authenticated commands
  case class AuthenticatedJoinChat(sessionToken: String, from: ActorRef[Client.Command]) extends Command
  case class AuthenticatedLeave(sessionToken: String, from: ActorRef[Client.Command]) extends Command
  
  // Legacy command (now deprecated - requires authentication)
  case class JoinChat(name: String, from: ActorRef[Client.Command]) extends Command
  case class Leave(name: String, from: ActorRef[Client.Command]) extends Command
  
  // Internal commands
  private final case class ReachabilityChange(reachabilityEvent: ReachabilityEvent) extends Command
  private case object CleanupExpiredSessions extends Command

  val ServerKey: ServiceKey[Server.Command] = ServiceKey("ChatServer")

  val members = new ObservableHashSet[User]()
  val unreachables = new ObservableHashSet[Address]()

  members.onChange{(ns, _) =>
    for(member <- ns){
      member.ref ! Client.MemberList(ns.toList.filter(y => ! unreachables.contains(y.ref.path.address)))
    }
  }

  unreachables.onChange{(ns, _) =>
    for(member <- members){
      member.ref ! Client.MemberList(members.toList.filter(y => ! unreachables.contains(y.ref.path.address)))
    }
  }

  def apply(): Behavior[Server.Command] = Behaviors.setup { context =>
    context.system.receptionist ! Receptionist.Register(ServerKey, context.self)

    val reachabilityAdapter = context.messageAdapter(ReachabilityChange)
    Cluster(context.system).subscriptions ! Subscribe(reachabilityAdapter, classOf[ReachabilityEvent])

    Upnp.bindPort(context)
    
    // Schedule periodic cleanup of expired sessions
    context.system.scheduler.scheduleWithFixedDelay(
      initialDelay = 1.minute,
      delay = 1.minute
    )(() => context.self ! CleanupExpiredSessions)(context.executionContext)

    context.log.info("Server started with authentication enabled")

    Behaviors.receiveMessage { message =>
      message match {
        // Keep track of unreachable members
        case ReachabilityChange(reachabilityEvent) =>
          reachabilityEvent match {
            case UnreachableMember(member) =>
              unreachables += member.address
              Behaviors.same
            case ReachableMember(member) =>
              unreachables -= member.address
              Behaviors.same
          }

        // ═══════════════════════════════════════════════════════════════════
        // AUTHENTICATION HANDLERS
        // ═══════════════════════════════════════════════════════════════════
        
        case Register(request, from) =>
          context.log.info("Registration request from {}", from.path)
          val response = AuthenticationService.registerUser(request)
          from ! Client.AuthResponse(response)
          Behaviors.same
          
        case Login(request, from) =>
          context.log.info("Login request for user: {}", request.username)
          val response = AuthenticationService.initiateLogin(request)
          from ! Client.AuthResponse(response)
          Behaviors.same
          
        case ChallengeResponseReceived(response, from) =>
          context.log.info("Challenge response from {}", from.path)
          val authResult = AuthenticationService.verifyChallenge(response, from)
          from ! Client.AuthResponse(authResult)
          
          // If login was successful, add to authenticated members
          authResult match {
            case LoginSuccess(_, _, username, _) =>
              context.log.info("User {} successfully authenticated", username)
            case _ =>
              context.log.warning("Authentication failed for challenge response")
          }
          Behaviors.same
          
        case Logout(request, from) =>
          context.log.info("Logout request from {}", from.path)
          AuthenticationService.invalidateSession(request.sessionToken)
          
          // Remove from members list
          val userOpt = AuthenticationService.getAuthenticatedUser(request.sessionToken)
          userOpt.foreach { user =>
            members -= user
            context.log.info("User {} logged out", user.name)
          }
          Behaviors.same

        // ═══════════════════════════════════════════════════════════════════
        // AUTHENTICATED OPERATIONS
        // ═══════════════════════════════════════════════════════════════════
        
        case AuthenticatedJoinChat(sessionToken, from) =>
          // Validate session and get user
          val (isValid, sessionOpt) = AuthenticationService.validateSession(sessionToken)
          
          if (isValid) {
            sessionOpt.foreach { session =>
              val user = model.User(session.username, from)
              members += user
              from ! Client.Joined(members.toList.filter(y => !unreachables.contains(y.ref.path.address)))
              context.log.info("Authenticated user {} joined chat", session.username)
            }
          } else {
            context.log.warning("Invalid session token for join request from {}", from.path)
            from ! Client.AuthError("Invalid or expired session. Please login again.")
          }
          Behaviors.same

        case AuthenticatedLeave(sessionToken, from) =>
          val userOpt = AuthenticationService.getAuthenticatedUser(sessionToken)
          userOpt.foreach { user =>
            members -= user
            context.log.info("Authenticated user {} left chat", user.name)
          }
          Behaviors.same

        // ═══════════════════════════════════════════════════════════════════
        // LEGACY HANDLERS (NOW REQUIRE AUTHENTICATION)
        // ═══════════════════════════════════════════════════════════════════

        case JoinChat(name, from) =>
          context.log.warning("Unauthenticated join attempt from {} with name: {}", from.path, name)
          from ! Client.AuthError("Authentication required. Please register/login first.")
          Behaviors.same

        case Leave(name, from) =>
          context.log.warning("Unauthenticated leave attempt from {} with name: {}", from.path, name)
          // Allow graceful disconnect without authentication
          val user = model.User(name, from)
          members -= user
          Behaviors.same
          
        // ═══════════════════════════════════════════════════════════════════
        // MAINTENANCE
        // ═══════════════════════════════════════════════════════════════════
        
        case CleanupExpiredSessions =>
          AuthenticationService.cleanup()
          Behaviors.same
      }
    }
  }
}

object ServerApp extends App {
  val config = ConfigFactory.load()
  val mainSystem = akka.actor.ActorSystem("HelloSystem", MyConfiguration.askServerConfig(2222).withFallback(config)) //classic
  val typedSystem: ActorSystem[Nothing] = mainSystem.toTyped
  val cluster = Cluster(typedSystem)
  cluster.manager ! Join(cluster.selfMember.address)
  AkkaManagement(mainSystem).start()
  //val serviceDiscovery = Discovery(mainSystem).discovery
  ClusterBootstrap(mainSystem).start() 
  //val greeterMain: ActorSystem[ChatServer.Command] = ActorSystem(ChatServer(), "HelloSystem")
  mainSystem.spawn(Server(), "ChatServer")
}
