package blackjack

import akka.actor.Address
import akka.actor.typed.receptionist.Receptionist
import akka.actor.typed.scaladsl.Behaviors
import akka.actor.typed.{ActorRef, Behavior, PostStop}
import akka.cluster.ClusterEvent.{MemberEvent, ReachabilityEvent, ReachableMember, UnreachableMember}
import akka.cluster.typed._
import blackjack.model.{CardMeta, User}
import blackjack.protocol.JsonSerializable
import scalafx.application.Platform
import scalafx.collections.ObservableHashSet

object Client {
  sealed trait Command extends JsonSerializable
  //-------------------//
  // Internal protocol //
  //-------------------//
  case object start extends Command
  case class StartJoin(name: String) extends Command
  final case class Joined(list: Iterable[User]) extends Command
  final case class SendMessageL(target: ActorRef[Client.Command], content: String) extends Command
  final case object FindTheServer extends Command
  private case class ListingResponse(listing: Receptionist.Listing) extends Command
  private final case class MemberChange(event: MemberEvent) extends Command
  private final case class ReachabilityChange(reachabilityEvent: ReachabilityEvent) extends Command

  // Authentication protocol
  case class RegisterUser(username: String, password: String) extends Command
  case class LoginUser(username: String, password: String) extends Command
  case class AuthResponse(response: blackjack.security.AuthMessage) extends Command
  case class AuthError(message: String) extends Command
  case class LogoutUser() extends Command
  
  // Session management
  var currentSessionToken: Option[String] = None
  var pendingChallenge: Option[blackjack.security.AuthChallenge] = None
  var pendingPassword: Option[String] = None

  val members = new ObservableHashSet[User]()
  val unreachables = new ObservableHashSet[Address]()
  var roomList = new ObservableHashSet[User]()

  members.onChange{(ns, _) =>
    Platform.runLater {
      Lobby.control.updateList(ns.toList.filter(y => ! unreachables.contains(y.ref.path.address)))
    }
  }

  unreachables.onChange{(ns, _) =>
    Platform.runLater {
      Lobby.control.updateList(members.toList.filter(y => ! unreachables.contains(y.ref.path.address)))
      for (user <- roomList.toList.filter(y => unreachables.contains(y.ref.path.address))) {
        if (user.ref == ClientMem.hostRef.get) {
          ClientMem.ownRef.foreach(_ ! HostLeaveRoomReceive)
        } else {
          ClientMem.ownRef.foreach(_ ! ClientLeaveRoomReceive(user))
        }
        roomList -= user
      }
    }
  }

  roomList.onChange{(ns, _) =>
    ClientMem.roomList = roomList
    Platform.runLater {
      Lobby.control.updateRoomList(roomList)
    }
  }

  //----------------//
  // Lobby protocol //
  //----------------//
  final case class MemberList(list: Iterable[User]) extends Command
  final case class LobbyList(list: Iterable[User]) extends Command
  final case class RoomList(list: Iterable[User]) extends Command
  final case object NewRoom extends Command

  final case class IsInvitable(from: ActorRef[Client.Command]) extends Command
  final case class IsInvitableResponse(userTarget: User, result: Boolean) extends Command
  final case class SendInvitation(target: ActorRef[Client.Command]) extends Command
  final case class ReceiveInvitation(from: User) extends Command
  final case class AcceptInvitation(sender: User) extends Command
  final case class RejectInvitation(sender: User) extends Command
  final case class InvitationResponse(choice: Boolean, from: User) extends Command

  final case object ResetRoomList extends Command
  final case class AddToRoomList(from: User) extends Command
  final case class RemoveFromRoomList(from: User) extends Command
  final case class HostLeaveRoom(from: User) extends Command
  final case object HostLeaveRoomReceive extends Command
  final case class ClientLeaveRoom(from: User) extends Command
  final case class ClientLeaveRoomReceive(from: User) extends Command

  final case class GameStart(target: ActorRef[Client.Command]) extends Command
  final case object GameStartReceive extends Command

  //---------------//
  // Game protocol //
  //---------------//
  final case class  RoundStart(target: User) extends Command
  final case object RoundStartReceive extends Command

  final case class GiveCard(cardMeta: CardMeta, target: User) extends Command
  final case class ReceiveCard(cardMeta: CardMeta) extends Command

  final case class AnnounceTurn(currentUser: User, target: User) extends Command
  final case class AnnounceTurnReceive(currentUser: User) extends Command

  final case class PlayerHit(currentUser: User) extends Command
  final case class PlayerStand(currentUser: User) extends Command

  final case class IncreaseBetSend(hostRef: ActorRef[Client.Command]) extends Command
  final case class IncreaseBetReceive(from: User) extends Command

  final case class DecreaseBetSend(hostRef: ActorRef[Client.Command]) extends Command
  final case class DecreaseBetReceive(from: User) extends Command

  final case class UpdateBet(target: User, user: User, amt: Int) extends Command
  final case class UpdateBetReceive(user: User, amt: Int) extends Command

  final case class ConfirmBetSend(hostRef: ActorRef[Client.Command]) extends Command
  final case class ConfirmBetReceive(from: User) extends Command
  final case object ConfirmBetReceiveAck extends Command

  final case class UpdateBalAndBet(target: User, player: User, bal: Int, bet: Int) extends Command
  final case class UpdateBalAndBetReceive(player: User, bal: Int, bet: Int) extends Command

  final case class AnnounceHouseWin(target: User) extends Command
  final case object AnnounceHouseWinReceive extends Command

  final case class AnnounceWinResult(target: User, playerResult: String) extends Command
  final case class AnnounceWinResultReceive(playerResult: String) extends Command

  var defaultBehavior: Option[Behavior[Client.Command]] = None
  var remoteOpt: Option[ActorRef[Server.Command]] = None
  var nameOpt: Option[String] = None

  def messageStarted(): Behavior[Client.Command] =
    Behaviors.receive[Client.Command] { (context, message) =>
      message match {
        case ReachabilityChange(reachabilityEvent) =>
          reachabilityEvent match {
            case UnreachableMember(member) =>
              unreachables += member.address
              Behaviors.same
            case ReachableMember(member) =>
              unreachables -= member.address
              Behaviors.same
          }

        case MemberList(list: Iterable[User]) =>
          members.clear()
          members ++= list
          Behaviors.same
        case NewRoom =>
          ClientMem.hostRef = Option(context.self)
          roomList += User(ClientMem.ownName, context.self)
          Behaviors.same
        case IsInvitable(from) =>
          if (roomList.size == 0) {
            from ! IsInvitableResponse(User(ClientMem.ownName, context.self), result = true)
          } else {
            from ! IsInvitableResponse(User(ClientMem.ownName, context.self), result = false)
          }
          Behaviors.same
        case IsInvitableResponse(from, result) =>
          Platform.runLater {
            Lobby.control.playerInviteResult(from, result)
          }
          Behaviors.same
        case SendInvitation(target) =>
          target ! ReceiveInvitation(User(ClientMem.ownName, context.self))
          Behaviors.same
        case ReceiveInvitation(from) =>
          Platform.runLater {
            Lobby.control.playerInvited(from)
          }
          Behaviors.same
        case AcceptInvitation(sender) =>
          roomList += User(ClientMem.ownName, context.self)
          ClientMem.hostRef = Option(sender.ref)
          sender.ref ! InvitationResponse(choice = true, User(ClientMem.ownName, context.self))
          Behaviors.same
        case RejectInvitation(sender) =>
          sender.ref ! InvitationResponse(choice = false, User(ClientMem.ownName, context.self))
          Behaviors.same
        case InvitationResponse(choice, from) =>
          if (choice) { //If accepted invitation
            roomList += from
            for(outerUser <- roomList) { //For each players in the room
              if (outerUser.ref != ClientApp.ownRef) { //Except itself (the host)
                for(user <- roomList) {  //Send each player info about all players in the room
                  outerUser.ref ! Client.AddToRoomList(user)
                }
              }
            }
          }
          Platform.runLater {
            Lobby.control.showInvitationResponse(choice, from)
          }
          Behaviors.same
        case AddToRoomList(from) =>
          roomList += from
          Behaviors.same
        case RemoveFromRoomList(from) =>
          roomList -= from
          Behaviors.same
        case ResetRoomList =>
          roomList.clear()
          ClientMem.hostRef = None
          Behaviors.same
        case HostLeaveRoom(target) =>
          target.ref ! Client.HostLeaveRoomReceive
          Behaviors.same
        case HostLeaveRoomReceive =>
          Platform.runLater {
            Lobby.control.hostLeft()
          }
          Behaviors.same
        case ClientLeaveRoom(target) =>
          target.ref ! Client.ClientLeaveRoomReceive(User(ClientMem.ownName, context.self)) //Announce leaving
          Behaviors.same
        case ClientLeaveRoomReceive(from) =>
          ClientMem.ownRef.foreach(_ ! Client.RemoveFromRoomList(from))
          Platform.runLater {
            if (ClientMem.isPlaying)
            Board.control.clientSuddenLeft(from)
          }
          Behaviors.same

        case GameStart(target) =>
          target ! Client.GameStartReceive
          Behaviors.same
        case GameStartReceive =>
          Platform.runLater {
            Lobby.control.gameLoad()
          }
          Behaviors.same

        case RoundStart(target) =>
          target.ref ! Client.RoundStartReceive
          Behaviors.same
        case RoundStartReceive =>
          Platform.runLater {
            Board.control.roundStartReceive()
          }
          Behaviors.same

        case GiveCard(cardMeta, target) =>
          target.ref ! Client.ReceiveCard(cardMeta)
          Behaviors.same
        case ReceiveCard(cardMeta) =>
          Platform.runLater {
            Board.control.updateCard(cardMeta)
          }
          Behaviors.same

        case AnnounceTurn(currentUser, target) =>
          target.ref ! Client.AnnounceTurnReceive(currentUser)
          Behaviors.same
        case AnnounceTurnReceive(currentUser) =>
          Platform.runLater {
            Board.control.announceTurnReceive(currentUser)
          }
          Behaviors.same
        case PlayerHit(currentUser) =>
          Platform.runLater {
            Board.control.playerHitReceive(currentUser)
          }
          Behaviors.same
        case PlayerStand(currentUser) =>
          Platform.runLater {
            Board.control.playerStandReceive(currentUser)
          }
          Behaviors.same

        case IncreaseBetSend(hostRef) =>
          hostRef ! Client.IncreaseBetReceive(User(ClientMem.ownName, context.self))
          Behaviors.same
        case IncreaseBetReceive(from) =>
          Platform.runLater {
            Board.control.increaseBetReceive(from)
          }
          Behaviors.same

        case DecreaseBetSend(hostRef) =>
          hostRef ! Client.DecreaseBetReceive(User(ClientMem.ownName, context.self))
          Behaviors.same
        case DecreaseBetReceive(from) =>
          Platform.runLater {
            Board.control.decreaseBetReceive(from)
          }
          Behaviors.same

        case UpdateBet(target, user, amt) =>
          target.ref ! Client.UpdateBetReceive(user, amt)
          Behaviors.same
        case UpdateBetReceive(user, amt) =>
          Platform.runLater {
            Board.control.updateBetReceive(user, amt)
          }
          Behaviors.same

        case ConfirmBetSend(hostRef) =>
          hostRef ! Client.ConfirmBetReceive(User(ClientMem.ownName, context.self))
          Behaviors.same
        case ConfirmBetReceive(from) =>
          Platform.runLater {
            Board.control.confirmBetReceive(from)
          }
          from.ref ! ConfirmBetReceiveAck
          Behaviors.same
        case ConfirmBetReceiveAck =>
          Platform.runLater {
            Board.control.confirmBetReceiveAck()
          }
          Behaviors.same

        case UpdateBalAndBet(target, player, bal, bet) =>
          target.ref ! Client.UpdateBalAndBetReceive(player, bal, bet)
          Behaviors.same
        case UpdateBalAndBetReceive(player, bal, bet) =>
          Platform.runLater {
            Board.control.updateBalAndBetReceive(player, bal, bet)
          }
          Behaviors.same

        case AnnounceHouseWin(target) =>
          target.ref ! Client.AnnounceHouseWinReceive
          Behaviors.same
        case AnnounceHouseWinReceive =>
          Platform.runLater {
            Board.control.announceHouseWin()
          }
          Behaviors.same

        case AnnounceWinResult(target, playerResult) =>
          target.ref ! Client.AnnounceWinResultReceive(playerResult)
          Behaviors.same
        case AnnounceWinResultReceive(playerResult) =>
          Platform.runLater {
            Board.control.announceWinResult(playerResult)
          }
          Behaviors.same
        case _=>
          Behaviors.unhandled
      }
    }.receiveSignal {
      case (context, PostStop) =>
        for (name <- nameOpt; remote <- remoteOpt){
          remote ! Server.Leave(name, context.self)
        }
        defaultBehavior.getOrElse(Behaviors.same)
    }

  def apply(): Behavior[Client.Command] =
    Behaviors.setup { context =>
      var counter = 0
      // (1) a ServiceKey is a unique identifier for this actor
      Upnp.bindPort(context)

      val reachabilityAdapter = context.messageAdapter(ReachabilityChange)
      Cluster(context.system).subscriptions ! Subscribe(reachabilityAdapter, classOf[ReachabilityEvent])

      // (2) Create an ActorRef, AKA Receptionist Listing “adapter.”
      val listingAdapter: ActorRef[Receptionist.Listing] = context.messageAdapter { listing =>
        println(s"listingAdapter:listing: ${listing.toString}")
        Client.ListingResponse(listing) //To tell receptionist how to reply us after contacting it in step 4
      }
      // (3) Tell Receptionist we want to subscribe to events related to Server.ServerKey (Server actor)
      context.system.receptionist ! Receptionist.Subscribe(Server.ServerKey, listingAdapter)

      defaultBehavior = Some(Behaviors.receiveMessage { message =>
        message match {
          case Client.start =>
            context.self ! FindTheServer
            Behaviors.same
          // (4) Ask Receptionist to find listings of Server.ServerKey (Server actor)
          case FindTheServer =>
            println(s"Client received FindTheServer message")
            context.system.receptionist ! Receptionist.Find(Server.ServerKey, listingAdapter)
            Behaviors.same
          // (5) Receptionist sends us set of ActorRef[Server.Command], only 1 for now
          case ListingResponse(Server.ServerKey.Listing(listings)) =>
            val xs: Set[ActorRef[Server.Command]] = listings
            for (x <- xs) {
              remoteOpt = Some(x)
            }
            Behaviors.same
          case StartJoin(name) =>
            nameOpt = Option(name)
            // Check if we have a valid session token
            currentSessionToken match {
              case Some(token) =>
                // Use authenticated join
                remoteOpt.foreach (_ ! Server.AuthenticatedJoinChat(token, context.self))
              case None =>
                // No authentication - this will be rejected by the server
                context.log.warning("Attempting to join without authentication")
                remoteOpt.foreach (_ ! Server.JoinChat(name, context.self))
            }
            Behaviors.same
            
          // ═══════════════════════════════════════════════════════════════════
          // AUTHENTICATION HANDLERS
          // ═══════════════════════════════════════════════════════════════════
          
          case RegisterUser(username, password) =>
            context.log.info("Registering user: {}", username)
            val request = blackjack.security.RegisterRequest(username, password)
            remoteOpt.foreach(_ ! Server.Register(request, context.self))
            Behaviors.same
            
          case LoginUser(username, password) =>
            context.log.info("Logging in user: {}", username)
            pendingPassword = Some(password) // Store for challenge response
            val request = blackjack.security.LoginRequest(username)
            remoteOpt.foreach(_ ! Server.Login(request, context.self))
            Behaviors.same
            
          case AuthResponse(response) =>
            handleAuthResponse(response, context)
            Behaviors.same
            
          case AuthError(message) =>
            context.log.error("Authentication error: {}", message)
            Platform.runLater {
              // Show error to user - you'll need to implement this in your UI
              // For now, just log it
              println(s"Authentication Error: $message")
            }
            Behaviors.same
            
          case LogoutUser() =>
            currentSessionToken.foreach { token =>
              val request = blackjack.security.LogoutRequest(token)
              remoteOpt.foreach(_ ! Server.Logout(request, context.self))
              currentSessionToken = None
              pendingChallenge = None
              pendingPassword = None
            }
            Behaviors.same
          case Client.Joined(x) =>
            Platform.runLater {
              Lobby.control.playerJoined()
              ClientApp.stage.setTitle(s"Blackjack | ${nameOpt.get}")
            }
            members.clear()
            members ++= x
            messageStarted()
          case _=>
            Behaviors.unhandled
        }
      })
      defaultBehavior.get
      }
      
  // ═══════════════════════════════════════════════════════════════════════
  // AUTHENTICATION HELPER FUNCTIONS
  // ═══════════════════════════════════════════════════════════════════════
  
  private def handleAuthResponse(response: blackjack.security.AuthMessage, context: akka.actor.typed.scaladsl.ActorContext[Command]): Unit = {
    response match {
      case blackjack.security.RegisterResponse(success, message, username) =>
        context.log.info("Registration response: success={}, message={}", success, message)
        Platform.runLater {
          println(s"Registration: $message")
          if (success) {
            println(s"Successfully registered user: ${username.getOrElse("unknown")}")
          }
        }
        
      case challenge: blackjack.security.AuthChallenge =>
        context.log.info("Received authentication challenge")
        pendingChallenge = Some(challenge)
        
        // Respond to the challenge using the stored password
        pendingPassword match {
          case Some(password) =>
            // The challenge response should use the client's timestamp, not the server's
            val clientTimestamp = System.currentTimeMillis()
            
            // For the challenge response, we need to hash the password the same way the server does
            // This should match the server's stored password hash
            val passwordHash = hashPassword(password)
            
            val responseHash = blackjack.security.CryptoUtils.computeChallengeResponse(
              nonce = challenge.nonce,
              timestamp = clientTimestamp,
              passwordHash = passwordHash
            )
            
            val challengeResponse = blackjack.security.ChallengeResponse(
              username = nameOpt.getOrElse(""), // Use the username from login
              nonce = challenge.nonce,
              timestamp = clientTimestamp,
              response = responseHash
            )
            
            remoteOpt.foreach(_ ! Server.ChallengeResponseReceived(challengeResponse, context.self))
            pendingPassword = None // Clear the password
            
          case None =>
            context.log.error("Received challenge but no password stored")
        }
        
      case success: blackjack.security.LoginSuccess =>
        context.log.info("Login successful for user: {}", success.username)
        currentSessionToken = Some(success.sessionToken)
        nameOpt = Some(success.username) // Update the stored username
        
        Platform.runLater {
          println(s"Successfully logged in as: ${success.username}")
          println(s"Session expires at: ${new java.util.Date(success.expiresAt)}")
        }
        
      case failure: blackjack.security.LoginFailure =>
        context.log.warning("Login failed: {}", failure.message)
        currentSessionToken = None
        pendingChallenge = None
        pendingPassword = None
        
        Platform.runLater {
          println(s"Login failed: ${failure.message}")
          failure.retryAfterMs.foreach { retryMs =>
            println(s"Please wait ${retryMs / 1000} seconds before retrying")
          }
        }
    }
  }
  
  /**
   * Simple password hashing for challenge response.
   * This should match the server's expectation.
   */
  private def hashPassword(password: String): String = {
    val digest = java.security.MessageDigest.getInstance("SHA-256")
    val hash = digest.digest(password.getBytes("UTF-8"))
    java.util.Base64.getEncoder.encodeToString(hash)
  }
}
